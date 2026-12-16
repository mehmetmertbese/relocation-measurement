#!/usr/bin/env python3
"""Analyze cutover runs recorded by measure-cutover.sh.

    analyze-cutover.py run <run-dir> [--csv FILE]   one run: print the timeline, append a CSV row
    analyze-cutover.py summary <csv>                median / p95 / max per column, per mode and direction

All times are milliseconds after T0, the moment set-role.sh started on the
target site (taken from that site's /var/log/u17-roles.log). Times measured
on other nodes depend on clock sync; the run records each node's NTP/chrony
offset (max_clock_offset_ms). The two *_switch_gap_ms columns are measured
on one router's clock and don't depend on sync at all.

Columns:
  bgp_site_to_pe   first BGP UPDATE from the target site, seen on its DC-PE
  bgp_pe_to_rr     first UPDATE from the target DC-PE, seen on core-p (RR)
  bgp_rr_to_agg    first UPDATE from the RR, seen on agg-pe
  bgp_rr_to_dn     first UPDATE from the RR, seen on dn-pe
  fib_agg          kernel route change for 10.30.17.1 on agg-pe (VRF N3)
  fib_dn           kernel route change for the UE pool (or the NAT block) on dn-pe (VRF N6)
  ul_last_old      last uplink probe packet leaving agg-pe toward the old site
  ul_first_new     first uplink probe packet leaving agg-pe toward the new site
  dl_last_old      last downlink probe packet leaving dn-pe with the old site's label
  dl_first_new     first downlink probe packet leaving dn-pe with the new site's label
  ul/dl_switch_gap_ms  first_new - last_old (negative: both paths used for a while)
  probe_*          from probe.py: packets sent and lost, longest gap
  rtt_before_ms / rtt_after_ms / rtt_settled_ms / reordered / reorder_extent / duplicates
                   effects on the probe traffic (probe-effects.py on the per-packet log)
  tcp_*            with --traffic tcp (tcp-effects.py on the UE's capture): completed (1/0),
                   longest stall and its start, goodput dip start and recovery, goodput
                   before and minimum, retransmissions, duplicate ACKs, max RTT at the switch
  chg_ul_err_pkts / chg_dl_err_pkts
                   charging error for the probe's session (charging-check.py): what the
                   SMF was told minus what the probe sent, in packets; < 0 = usage lost
  chg_proxy_loss_bytes  usage the UPFs reported that the proxy didn't pass on
  n4_mod_p50_ms / n4_mod_p95_ms        Modification latency at the SMF, no migration
  n4_mod_dw_p50_ms / n4_mod_dw_p95_ms  ... during dual-write (both UPFs written)
  overlap_s        how long both sites held the sessions (migration start -> drain done;
                   none mode: T0 -> end of the run)
  <site>_w_before / <site>_w_overlap   RAPL power (packages + DRAM) of each site before
                   the migration and during the overlap
  <site>_cpu_overlap   CPU busy fraction of each site during the overlap
  overlap_extra_j  extra energy of both sites during the overlap vs. before it
"""
import argparse
import csv
import importlib.util
import json
import os
import re
import socket
import statistics
import struct
import sys

MAGIC = b"U17P"
LABEL = {"edge": 16003, "central": 16004}           # prefix-SIDs of the DC-PEs
PE_LO = {"edge": "10.255.0.3", "central": "10.255.0.4"}
SITE_IPS = {"edge": {"192.168.13.2", "192.168.16.2"}, "central": {"192.168.23.2", "192.168.26.2"}}
RR, AGG, DN = "10.255.0.1", "10.255.0.2", "10.255.0.5"
U17_N3 = "10.30.17.1"
UE_POOL = "10.100.17.0/28"
NAT_POOL = "198.51.100.16/28"

COLUMNS = ["run", "mode", "traffic", "from", "to", "pps", "role_cmd_ms",
           "bgp_site_to_pe", "bgp_pe_to_rr", "bgp_rr_to_agg", "bgp_rr_to_dn",
           "fib_agg", "fib_dn",
           "ul_last_old", "ul_first_new", "ul_switch_gap_ms",
           "dl_last_old", "dl_first_new", "dl_switch_gap_ms",
           "probe_sent", "probe_lost", "probe_longest_gap_ms",
           "rtt_before_ms", "rtt_after_ms", "rtt_settled_ms", "reordered", "reorder_extent", "duplicates",
           "tcp_completed", "tcp_stall_ms", "tcp_stall_start_ms", "tcp_dip_start_ms", "tcp_recovery_ms",
           "tcp_mbps_before", "tcp_mbps_min", "tcp_retrans", "tcp_dupacks", "tcp_rtt_max_ms",
           "chg_ul_err_pkts", "chg_dl_err_pkts", "chg_proxy_loss_bytes",
           "n4_mod_p50_ms", "n4_mod_p95_ms", "n4_mod_dw_p50_ms", "n4_mod_dw_p95_ms",
           "overlap_s", "edge_w_before", "edge_w_overlap", "central_w_before", "central_w_overlap",
           "edge_cpu_overlap", "central_cpu_overlap", "overlap_extra_j",
           "max_clock_offset_ms"]


# ------------------------------------------------------------------ pcap reading
def pcap_packets(path):
    """Yield (timestamp, network-layer protocol, bytes from that layer on)."""
    if not os.path.exists(path):
        return
    with open(path, "rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24:
            return
        magic = hdr[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            e = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            e = ">"
        else:
            raise ValueError("%s: not a pcap file (pcapng is not supported)" % path)
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        linktype = struct.unpack(e + "I", hdr[20:24])[0] & 0xFFFF
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            sec, frac, incl, _ = struct.unpack(e + "IIII", rec)
            data = f.read(incl)
            ts = sec + frac / (1e9 if nano else 1e6)
            if linktype == 1:            # Ethernet
                proto, off = struct.unpack("!H", data[12:14])[0], 14
                while proto in (0x8100, 0x88A8) and len(data) >= off + 4:
                    proto, off = struct.unpack("!H", data[off + 2:off + 4])[0], off + 4
            elif linktype == 113:        # Linux cooked (SLL)
                proto, off = struct.unpack("!H", data[14:16])[0], 16
            elif linktype == 276:        # Linux cooked v2 (SLL2)
                proto, off = struct.unpack("!H", data[0:2])[0], 20
            elif linktype in (101, 12):  # raw IP
                proto, off = 0x0800, 0
            else:
                continue
            yield ts, proto, data[off:]


def mpls_stack(data):
    """(labels, rest) for an MPLS packet."""
    labels, off = [], 0
    while len(data) >= off + 4:
        word = struct.unpack("!I", data[off:off + 4])[0]
        labels.append(word >> 12)
        off += 4
        if word & 0x100:  # bottom of stack
            break
    return labels, data[off:]


def ipv4(data):
    """(src, dst, proto, payload) or None."""
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    total = struct.unpack("!H", data[2:4])[0]
    return (socket.inet_ntoa(data[12:16]), socket.inet_ntoa(data[16:20]), data[9],
            data[ihl:total if total >= ihl else None])


def probe_payload(ip_packet):
    """(direction, seq) if this IPv4 packet carries a probe.py packet.

    Uplink: GTP-U to 10.30.17.1 with the probe's inner UDP packet.
    Downlink, as it leaves dn-pe: plain UDP from the DN echo to the UE."""
    p = ipv4(ip_packet)
    if not p or p[2] != 17:
        return None
    src, dst, _, udp = p
    if len(udp) < 8:
        return None
    dport = struct.unpack("!H", udp[2:4])[0]
    body = udp[8:]
    if dport == 2152 and dst == U17_N3:          # GTP-U uplink
        if len(body) < 8:
            return None
        flags = body[0]
        off = 8 + (4 if flags & 0x07 else 0)
        # skip extension headers
        if flags & 0x04 and len(body) > off - 1:
            nxt = body[off - 1]
            while nxt and len(body) > off:
                ln = body[off] * 4
                if ln == 0:
                    return None
                nxt = body[off + ln - 1]
                off += ln
        inner = ipv4(body[off:])
        if inner and inner[2] == 17 and inner[3][8:12] == MAGIC:
            return "ul", struct.unpack("!I", inner[3][12:16])[0]
        return None
    if body[:4] == MAGIC:
        return "dl", struct.unpack("!I", body[4:8])[0]
    return None


def bgp_updates(path):
    """[(ts, src, dst)] for every TCP segment carrying at least one BGP UPDATE."""
    out = []
    for ts, proto, data in pcap_packets(path):
        if proto != 0x0800:
            continue
        p = ipv4(data)
        if not p or p[2] != 6 or len(p[3]) < 20:
            continue
        src, dst, _, tcp = p
        sport, dport = struct.unpack("!HH", tcp[:4])
        if 179 not in (sport, dport):
            continue
        payload = tcp[(tcp[12] >> 4) * 4:]
        i = payload.find(b"\xff" * 16)
        while i >= 0 and len(payload) >= i + 19:
            if payload[i + 18] == 2:
                out.append((ts, src, dst))
                break
            ln = struct.unpack("!H", payload[i + 16:i + 18])[0]
            if ln < 19:
                break
            i = payload.find(b"\xff" * 16, i + ln)
    return out


# ------------------------------------------------------------------ one run
def read_meta(run_dir):
    meta = {}
    with open(os.path.join(run_dir, "meta.env")) as f:
        for line in f:
            if "=" in line:
                k, v = line.strip().split("=", 1)
                meta[k] = v
    return meta


def read_t0(run_dir, to, not_before):
    """(T0, T1) of the takeover on the target site."""
    path = os.path.join(run_dir, to + "-site", "u17-roles.log")
    best = None
    with open(path) as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 4 and parts[3] == "takeover" and parts[2] == to:
                t0, t1 = float(parts[0]), float(parts[1])
                if t0 >= not_before:
                    best = (t0, t1)
    if not best:
        raise SystemExit("%s: no takeover by %s after the run started" % (path, to))
    return best


def first_after(events, t0, pred=lambda *_: True):
    for ev in sorted(events):
        if ev[0] >= t0 and pred(*ev[1:]):
            return ev[0]
    return None


def fib_change(path, t0, *prefixes):
    """Time of the first 'ip monitor' line after t0 that mentions one of the prefixes."""
    if not os.path.exists(path):
        return None
    with open(path) as f:
        for line in f:
            parts = line.split(" ", 1)
            try:
                ts = float(parts[0])
            except ValueError:
                continue
            if ts >= t0 and len(parts) > 1 and any(
                    re.search(r"(^|\s)%s(\s|$)" % re.escape(p), parts[1]) for p in prefixes):
                return ts
    return None


def dataplane(run_dir, frm, to):
    """Uplink seen at agg-pe, downlink seen at dn-pe: per path, first and last probe packet."""
    ul = {}  # path -> [first ts, last ts, count]
    for name in ("agg-edge", "agg-core"):
        for ts, proto, data in pcap_packets(os.path.join(run_dir, "agg-pe", "data-%s.pcap" % name)):
            if proto != 0x8847:
                continue
            labels, rest = mpls_stack(data)
            hit = probe_payload(rest)
            if hit and hit[0] == "ul":
                # agg-edge: one label (edge-dc-pe is the next hop, PHP); agg-core: [16004, vpn]
                path = "edge" if name == "agg-edge" else ("central" if labels and labels[0] == LABEL["central"] else "other")
                r = ul.setdefault(path, [ts, ts, 0])
                r[0], r[1], r[2] = min(r[0], ts), max(r[1], ts), r[2] + 1
    dl = {}
    for ts, proto, data in pcap_packets(os.path.join(run_dir, "dn-pe", "data-dn-core.pcap")):
        if proto != 0x8847:
            continue
        labels, rest = mpls_stack(data)
        hit = probe_payload(rest)
        if hit and hit[0] == "dl" and labels:
            path = next((s for s, l in LABEL.items() if l == labels[0]), "other")
            r = dl.setdefault(path, [ts, ts, 0])
            r[0], r[1], r[2] = min(r[0], ts), max(r[1], ts), r[2] + 1
    return ul, dl


def last_old_first_new(paths, frm, to, t0):
    old, new = paths.get(frm), paths.get(to)
    last_old = old[1] if old else None
    first_new = new[0] if new else None
    # first_new must be after the takeover; earlier packets on the new path would
    # mean the run started with the wrong site active.
    if first_new is not None and first_new < t0 - 0.5:
        print("warning: probe packets used the new path before T0; was %s already active?" % to)
    return last_old, first_new


def clock_offsets(run_dir):
    worst = 0.0
    for node in os.listdir(run_dir):
        p = os.path.join(run_dir, node, "clock.txt")
        if not os.path.exists(p):
            continue
        with open(p) as f:
            txt = f.read()
        m = re.search(r"System time\s*:\s*([0-9.eE+-]+) seconds", txt)   # chronyc tracking
        if m:
            worst = max(worst, abs(float(m.group(1))))
        m = re.search(r"\boffset=([0-9.eE+-]+)", txt)                     # ntpq -c rv (ms)
        if m:
            worst = max(worst, abs(float(m.group(1))) / 1000.0)
    return worst * 1000 if worst else None


def probe_summary(run_dir):
    p = os.path.join(run_dir, "gnb", "probe.txt")
    sent = lost = gap = None
    if os.path.exists(p):
        txt = open(p).read()
        m = re.search(r"sent (\d+), received \d+, lost (\d+)", txt)
        if m:
            sent, lost = int(m.group(1)), int(m.group(2))
        m = re.search(r"longest gap: \d+ packets = ([0-9.]+) ms", txt)
        gap = float(m.group(1)) if m else (0.0 if sent is not None else None)
    return sent, lost, gap


def probe_effects(run_dir, t0):
    """Loss/RTT/reordering of the probe traffic around T0, from probe.py --log."""
    path = os.path.join(run_dir, "gnb", "probe.csv")
    if not os.path.exists(path):
        return {}
    spec = importlib.util.spec_from_file_location(
        "probe_effects", os.path.join(os.path.dirname(os.path.abspath(__file__)), "probe-effects.py"))
    pe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pe)
    rows = pe.load(path)
    return pe.analyze(rows, t0) if rows else {}


def load_script(name):
    spec = importlib.util.spec_from_file_location(
        name.replace("-", "_").replace(".py", ""), os.path.join(os.path.dirname(os.path.abspath(__file__)), name))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def charging(run_dir, t0):
    """Charging error of the probe's session (charging-check.py on the saved ledger)."""
    probe, usage = os.path.join(run_dir, "gnb", "probe.csv"), os.path.join(run_dir, "core", "usage.json")
    if not (os.path.exists(probe) and os.path.exists(usage)):
        return {}
    cc = load_script("charging-check.py")
    try:
        with open(usage) as f:
            entries = json.load(f) or []
        sent, recv = cc.load_probe(probe)
        return cc.analyze(sent, recv, entries, t0)
    except (SystemExit, ValueError) as e:
        print("charging check: %s" % e)
        return {}


def tcp_metrics(run_dir, t0):
    """TCP behaviour around T0 (tcp-effects.py on gnb/ue.pcap and gnb/iperf.json)."""
    pcap = os.path.join(run_dir, "gnb", "ue.pcap")
    if not os.path.exists(pcap):
        return {}
    te = load_script("tcp-effects.py")
    try:
        r = te.analyze(te.tcp_segments(pcap), t0)
    except SystemExit as e:
        print("TCP analysis: %s" % e)
        return {}
    ip = os.path.join(run_dir, "gnb", "iperf.json")
    if os.path.exists(ip):
        r.update(te.iperf_summary(ip))
    return {
        "tcp_completed": (1 if r.get("iperf_completed") else 0) if "iperf_completed" in r else None,
        "tcp_stall_ms": r["stall_ms"], "tcp_stall_start_ms": r["stall_start_ms"],
        "tcp_dip_start_ms": r["dip_start_ms"], "tcp_recovery_ms": r["recovery_ms"],
        "tcp_mbps_before": r["mbps_before"], "tcp_mbps_min": r["mbps_min_around_t0"],
        "tcp_retrans": r["retransmissions"], "tcp_dupacks": r["dupacks"], "tcp_rtt_max_ms": r["rtt_max_switch_ms"],
        "_tcp_error": r.get("iperf_error"), "_tcp_direction": r["direction"],
    }


def quantile(v, q):
    v = sorted(v)
    return round(v[min(len(v) - 1, int(q * (len(v) - 1) + 0.5))], 3) if v else None


def n4_latency(run_dir):
    path = os.path.join(run_dir, "core", "n4.json")
    if not os.path.exists(path):
        return {}
    with open(path) as f:
        es = json.load(f) or []
    base = [e["total_ms"] for e in es if e["type"] == "modification" and not e.get("phase")]
    dw = [e["total_ms"] for e in es if e["type"] == "modification" and e.get("phase") == "dual-write"]
    return {"n4_mod_p50_ms": quantile(base, .5), "n4_mod_p95_ms": quantile(base, .95),
            "n4_mod_dw_p50_ms": quantile(dw, .5), "n4_mod_dw_p95_ms": quantile(dw, .95)}


def parse_iso(v):
    """Seconds since the epoch from an RFC 3339 time as Go writes it (nanoseconds,
    "Z" or an offset); Python 3.10's fromisoformat accepts neither."""
    if not v:
        return None
    import datetime as dt
    import re
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)?$", v)
    if not m:
        raise ValueError("bad time %r" % v)
    frac = (m.group(2) or ".0")[1:7].ljust(6, "0")
    tz = m.group(3) or "Z"
    tz = "+00:00" if tz == "Z" else tz
    return dt.datetime.fromisoformat("%s.%s%s" % (m.group(1), frac, tz)).timestamp()


iso = parse_iso


def power_series(path):
    """[(t, busy, energy J of packages + DRAM)]; core/uncore (parts of a package) and
    psys (the whole platform, including the packages) are left out."""
    if not os.path.exists(path):
        return []
    out = []
    with open(path) as f:
        rd = csv.reader(f)
        hdr = next(rd, None)
        if not hdr:
            return []
        # packages and DRAM; core/uncore are parts of a package, psys includes it
        cols = [i for i, h in enumerate(hdr[2:], 2) if h.startswith("package") or h.startswith("dram")]
        for row in rd:
            try:
                out.append((float(row[0]), float(row[1]), sum(float(row[i]) for i in cols)))
            except (ValueError, IndexError):
                continue
    return out


def avg_power(series, a, b):
    """(watts, cpu busy) over [a, b], or (None, None)."""
    pts = [p for p in series if a <= p[0] <= b]
    if len(pts) < 2:
        return None, None
    dt_ = pts[-1][0] - pts[0][0]
    watts = (pts[-1][2] - pts[0][2]) / dt_ if dt_ > 0 and pts[-1][2] > 0 else None
    busy = sum(p[1] for p in pts[1:]) / (len(pts) - 1)
    return (round(watts, 2) if watts is not None else None), round(busy, 3)


def overlap_cost(run_dir, meta, t0):
    """Power of both sites before and during the overlap (both holding the sessions)."""
    start = float(meta["START"])
    a = b = None
    mig = os.path.join(run_dir, "core", "migrate.json")
    if meta["MODE"] == "dual" and os.path.exists(mig):
        with open(mig) as f:
            m = json.load(f)
        a, b = iso(m.get("started")), iso(m.get("done"))
        if a is not None and a < start:
            a = None  # a migration from an earlier run
    if a is None or b is None:
        a, b = t0, t0 + float(meta.get("AFTER", 8))
    res = {"overlap_s": round(b - a, 3)}
    extra, complete = 0.0, True
    for site in ("edge", "central"):
        ser = power_series(os.path.join(run_dir, site + "-site", "power.csv"))
        wb, _ = avg_power(ser, start, a)
        wo, bo = avg_power(ser, a, b)
        res[site + "_w_before"], res[site + "_w_overlap"], res[site + "_cpu_overlap"] = wb, wo, bo
        if wb is None or wo is None:
            complete = False
        else:
            extra += (wo - wb) * (b - a)
    res["overlap_extra_j"] = round(extra, 1) if complete else None
    return res


def ms(t, t0):
    return None if t is None else round(1000.0 * (t - t0), 3)


def analyze(run_dir):
    meta = read_meta(run_dir)
    frm, to = meta["FROM"], meta["TO"]
    t0, t1 = read_t0(run_dir, to, float(meta["START"]))

    def bgp(node):
        return bgp_updates(os.path.join(run_dir, node, "bgp.pcap"))

    row = {"run": meta["RUN"], "mode": meta["MODE"], "traffic": meta.get("TRAFFIC", "probe"),
           "from": frm, "to": to, "pps": meta["PPS"],
           "role_cmd_ms": ms(t1, t0)}
    row["bgp_site_to_pe"] = ms(first_after(bgp(to + "-dc-pe"), t0, lambda s, d: s in SITE_IPS[to]), t0)
    row["bgp_pe_to_rr"] = ms(first_after(bgp("core-p"), t0, lambda s, d: s == PE_LO[to]), t0)
    row["bgp_rr_to_agg"] = ms(first_after(bgp("agg-pe"), t0, lambda s, d: s == RR and d == AGG), t0)
    row["bgp_rr_to_dn"] = ms(first_after(bgp("dn-pe"), t0, lambda s, d: s == RR and d == DN), t0)
    row["fib_agg"] = ms(fib_change(os.path.join(run_dir, "agg-pe", "fib.log"), t0, U17_N3), t0)
    row["fib_dn"] = ms(fib_change(os.path.join(run_dir, "dn-pe", "fib.log"), t0, UE_POOL, NAT_POOL), t0)

    ul, dl = dataplane(run_dir, frm, to)
    for key, paths in (("ul", ul), ("dl", dl)):
        last_old, first_new = last_old_first_new(paths, frm, to, t0)
        row[key + "_last_old"] = ms(last_old, t0)
        row[key + "_first_new"] = ms(first_new, t0)
        row[key + "_switch_gap_ms"] = (round(1000.0 * (first_new - last_old), 3)
                                       if None not in (first_new, last_old) else None)
    row["probe_sent"], row["probe_lost"], row["probe_longest_gap_ms"] = probe_summary(run_dir)
    fx = probe_effects(run_dir, t0)
    for k in ("rtt_before_ms", "rtt_after_ms", "rtt_settled_ms", "reordered", "reorder_extent", "duplicates"):
        row[k] = fx.get(k)
    tcp = tcp_metrics(run_dir, t0)
    for k in COLUMNS:
        if k.startswith("tcp_"):
            row[k] = tcp.get(k)
    row["_tcp_error"], row["_tcp_direction"] = tcp.get("_tcp_error"), tcp.get("_tcp_direction")
    ch = charging(run_dir, t0)
    row["chg_ul_err_pkts"], row["chg_dl_err_pkts"] = ch.get("ul_error_packets"), ch.get("dl_error_packets")
    row["chg_proxy_loss_bytes"] = ch.get("proxy_loss_bytes")
    row.update(n4_latency(run_dir))
    row.update(overlap_cost(run_dir, meta, t0))
    off = clock_offsets(run_dir)
    row["max_clock_offset_ms"] = round(off, 3) if off is not None else None
    return row, ul, dl


def print_run(row, ul, dl):
    print("run %s: %s -> %s (%s mode, %s pps); ms after T0 (set-role.sh on %s-site)" % (
        row["run"], row["from"], row["to"], row["mode"], row["pps"], row["to"]))
    steps = [("set-role.sh vtysh command done", "role_cmd_ms"),
             ("UPDATE site -> %s-dc-pe" % row["to"], "bgp_site_to_pe"),
             ("UPDATE %s-dc-pe -> RR (core-p)" % row["to"], "bgp_pe_to_rr"),
             ("UPDATE RR -> agg-pe", "bgp_rr_to_agg"),
             ("UPDATE RR -> dn-pe", "bgp_rr_to_dn"),
             ("FIB change on agg-pe (N3)", "fib_agg"),
             ("FIB change on dn-pe (N6)", "fib_dn"),
             ("uplink: last packet to old site", "ul_last_old"),
             ("uplink: first packet to new site", "ul_first_new"),
             ("downlink: last packet from old site", "dl_last_old"),
             ("downlink: first packet from new site", "dl_first_new")]
    for label, k in steps:
        v = row[k]
        print("  %-40s %s" % (label, "-" if v is None else "%10.3f" % v))
    print("  uplink switch gap (agg-pe clock)        %s ms" % row["ul_switch_gap_ms"])
    print("  downlink switch gap (dn-pe clock)       %s ms" % row["dl_switch_gap_ms"])
    print("  probe: sent %s, lost %s, longest gap %s ms" % (
        row["probe_sent"], row["probe_lost"], row["probe_longest_gap_ms"]))
    print("  probe RTT %s -> %s ms, settled at %s ms; reordered %s (extent %s), duplicates %s" % (
        row["rtt_before_ms"], row["rtt_after_ms"], row["rtt_settled_ms"],
        row["reordered"], row["reorder_extent"], row["duplicates"]))
    if row.get("_tcp_direction"):
        print("  TCP %s: %s; stall %s ms from %s; goodput %s Mbit/s, min %s, dip %s -> recovered %s; "
              "%s retransmissions, %s dup ACKs, max RTT %s ms%s" % (
                  row["_tcp_direction"], {1: "completed", 0: "BROKEN"}.get(row["tcp_completed"], "?"),
                  row["tcp_stall_ms"], row["tcp_stall_start_ms"], row["tcp_mbps_before"], row["tcp_mbps_min"],
                  row["tcp_dip_start_ms"], row["tcp_recovery_ms"], row["tcp_retrans"], row["tcp_dupacks"],
                  row["tcp_rtt_max_ms"], "" if not row.get("_tcp_error") else " (iperf3: %s)" % row["_tcp_error"]))
    print("  charging error (SMF told - probe sent): uplink %s, downlink %s packets; proxy dropped %s B" % (
        row["chg_ul_err_pkts"], row["chg_dl_err_pkts"], row["chg_proxy_loss_bytes"]))
    print("  N4 Modification latency: p50/p95 %s/%s ms normally, %s/%s ms in dual-write" % (
        row.get("n4_mod_p50_ms"), row.get("n4_mod_p95_ms"), row.get("n4_mod_dw_p50_ms"), row.get("n4_mod_dw_p95_ms")))
    print("  overlap %s s: edge %s -> %s W (CPU %s), central %s -> %s W (CPU %s), extra energy %s J" % (
        row["overlap_s"], row["edge_w_before"], row["edge_w_overlap"], row["edge_cpu_overlap"],
        row["central_w_before"], row["central_w_overlap"], row["central_cpu_overlap"], row["overlap_extra_j"]))
    print("  max clock offset across nodes: %s ms" % row["max_clock_offset_ms"])
    print("  probe packets per path: uplink %s, downlink %s" % (
        {k: v[2] for k, v in ul.items()}, {k: v[2] for k, v in dl.items()}))


def cmd_run(a):
    row, ul, dl = analyze(a.run_dir)
    print_run(row, ul, dl)
    if a.csv:
        append_row(a.csv, row)


def append_row(path, row):
    """Append a row; a CSV written by an older version (other columns) is
    rewritten with the current columns first, keeping its rows."""
    if os.path.exists(path):
        with open(path, newline="") as f:
            rd = csv.DictReader(f)
            header, old = rd.fieldnames or [], list(rd)
        if header != COLUMNS:
            with open(path, "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=COLUMNS, extrasaction="ignore")
                w.writeheader()
                for r in old:
                    w.writerow(r)
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS, extrasaction="ignore")
        if new:
            w.writeheader()
        w.writerow(row)


def cmd_summary(a):
    with open(a.csv) as f:
        rows = list(csv.DictReader(f))
    groups = {}
    for r in rows:
        groups.setdefault((r["mode"], r.get("traffic") or "probe", r["from"], r["to"]), []).append(r)
    numeric = COLUMNS[6:]
    for (mode, traffic, frm, to), rs in sorted(groups.items()):
        print("\n%s mode, %s traffic, %s -> %s: %d runs" % (mode, traffic, frm, to, len(rs)))
        print("  %-24s %10s %10s %10s %10s" % ("", "median", "p95", "max", "n"))
        for c in numeric:
            vals = sorted(float(r[c]) for r in rs if r.get(c) not in (None, "", "None"))
            if not vals:
                continue
            p95 = vals[min(len(vals) - 1, int(round(0.95 * (len(vals) - 1))))]
            print("  %-24s %10.3f %10.3f %10.3f %10d" % (c, statistics.median(vals), p95, vals[-1], len(vals)))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("run_dir")
    r.add_argument("--csv")
    r.set_defaults(fn=cmd_run)
    s = sub.add_parser("summary")
    s.add_argument("csv")
    s.set_defaults(fn=cmd_summary)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
