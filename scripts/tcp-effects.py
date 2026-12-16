#!/usr/bin/env python3
"""How did a TCP flow behave while its path changed? Analyzes a packet capture
taken at the UE (tcpdump on ue0 in the "ue" namespace) of an iperf3 test.

    tcp-effects.py ue.pcap --t0 EPOCH [--iperf flow.json] [--plot out.png] [--window-ms 1000,3000] [--json]

The iperf3 data connection (the one to port 5201 carrying the most payload)
is followed in its data direction (UE -> server, or server -> UE with -R).
Times are ms relative to T0 (set-role.sh takeover).

  throughput       acked bytes per 20 ms: median before T0, after it settled,
                   the minimum around the switch, when it dipped (below 50% of the
                   level before) and when it recovered (back to >= 80% for 100 ms);
                   no dip: recovery 0
  stall            the longest time with data outstanding and no ACK progress,
                   and when it started
  retransmissions  segments sent again (count, the first one after T0)
  duplicate ACKs   ACKs repeating the same number while data is outstanding:
                   the receiver saw a gap (loss or reordering)
  RTT              from the UE's capture, only when the UE sends (Karn: no
                   samples from retransmitted segments): before, after, maximum
                   around the switch
  iperf3           (with --iperf) whether the test completed, its error, and
                   iperf3's own retransmission count
"""
import argparse
import json
import socket
import statistics
import struct

SERVER_PORT = 5201


def pcap_ip(path):
    """Yield (ts, IPv4 packet bytes) from a pcap of a TUN device (raw IP) or a cooked/Ethernet capture."""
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
            raise SystemExit("%s: not a pcap file" % path)
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        lt = struct.unpack(e + "I", hdr[20:24])[0] & 0xFFFF
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            sec, frac, incl, _ = struct.unpack(e + "IIII", rec)
            d = f.read(incl)
            ts = sec + frac / (1e9 if nano else 1e6)
            if lt in (101, 12, 228):          # raw IP / IPv4
                pkt = d
            elif lt == 1:                     # Ethernet
                pkt = d[14:] if d[12:14] == b"\x08\x00" else None
            elif lt == 113:                   # Linux cooked
                pkt = d[16:] if d[14:16] == b"\x08\x00" else None
            elif lt == 276:                   # Linux cooked v2
                pkt = d[20:] if d[0:2] == b"\x08\x00" else None
            else:
                pkt = None
            if pkt and pkt[0] >> 4 == 4:
                yield ts, pkt


def tcp_segments(path):
    """[(ts, src, sport, dst, dport, seq, ack, flags, payload_len)] for TCP to/from port 5201."""
    out = []
    for ts, p in pcap_ip(path):
        if p[9] != 6:
            continue
        ihl = (p[0] & 0x0F) * 4
        total = struct.unpack("!H", p[2:4])[0]
        t = p[ihl:]
        if len(t) < 20:
            continue
        sport, dport, seq, ack = struct.unpack("!HHII", t[:12])
        if SERVER_PORT not in (sport, dport):
            continue
        doff = (t[12] >> 4) * 4
        flags = t[13]
        plen = max(0, total - ihl - doff)
        out.append((ts, socket.inet_ntoa(p[12:16]), sport, socket.inet_ntoa(p[16:20]), dport, seq, ack, flags, plen))
    return out


def median(v):
    return statistics.median(v) if v else None


def analyze(segs, t0, bin_s=0.02):
    # the data connection: the flow carrying the most payload
    by_flow = {}
    for s in segs:
        a, b = (s[1], s[2]), (s[3], s[4])
        key = tuple(sorted([a, b]))
        by_flow.setdefault(key, {}).setdefault(a, 0)
        by_flow[key][a] += s[8]
    if not by_flow:
        raise SystemExit("no TCP to port %d in the capture" % SERVER_PORT)
    conn = max(by_flow, key=lambda k: sum(by_flow[k].values()))
    sender = max(by_flow[conn], key=by_flow[conn].get)
    ue_sends = sender[1] != SERVER_PORT
    data = [s for s in segs if (s[1], s[2]) == sender and tuple(sorted([(s[1], s[2]), (s[3], s[4])])) == conn]
    acks = [s for s in segs if (s[3], s[4]) == sender and tuple(sorted([(s[1], s[2]), (s[3], s[4])])) == conn]
    if not data:
        raise SystemExit("no data segments in the data connection")
    isn = data[0][5]

    def rel(x):
        return (x - isn) & 0xFFFFFFFF

    # retransmissions and RTT samples (Karn)
    max_end, retrans, first_rt = 0, 0, None
    sent_at = {}           # end seq -> send time, for segments sent once
    retransmitted = set()
    for s in data:
        if s[8] == 0:
            continue
        st, en = rel(s[5]), rel(s[5]) + s[8]
        if en <= max_end:
            retrans += 1
            retransmitted.add(en)
            sent_at.pop(en, None)
            if first_rt is None and s[0] >= t0:
                first_rt = s[0]
        else:
            sent_at[en] = s[0]
            max_end = en
    rtt = []               # (time, ms)
    pending = sorted(sent_at.items())
    i = 0
    last_ack, dupacks, ack_prog = 0, 0, []
    max_sent_by = []       # (time, highest end sent) to know what was outstanding
    hi, j = 0, 0
    data_sorted = sorted((s[0], rel(s[5]) + s[8]) for s in data if s[8] > 0)
    for a in acks:
        if not a[7] & 0x10:
            continue
        ack = rel(a[6])
        if ack > 1 << 31:   # before the ISN (SYN/ACK)
            continue
        while j < len(data_sorted) and data_sorted[j][0] <= a[0]:
            hi = max(hi, data_sorted[j][1])
            j += 1
        if ack > last_ack:
            ack_prog.append((a[0], ack))
            while i < len(pending) and pending[i][0] <= ack:
                en, t_sent = pending[i]
                if en not in retransmitted and ue_sends:
                    rtt.append((a[0], 1000 * (a[0] - t_sent)))
                i += 1
            last_ack = ack
        elif ack == last_ack and a[8] == 0 and hi > ack:
            dupacks += 1

    # stall: longest gap in ACK progress while data was outstanding
    stall, stall_at = 0.0, None
    prev_t = ack_prog[0][0] if ack_prog else None
    for t, _ in ack_prog[1:]:
        if t - prev_t > stall:
            stall, stall_at = t - prev_t, prev_t
        prev_t = t

    # throughput: acked bytes per bin
    bins = {}
    prev_ack = ack_prog[0][1] if ack_prog else 0
    for t, ack in ack_prog:
        b = int((t - t0) // bin_s)
        bins[b] = bins.get(b, 0) + (ack - prev_ack)
        prev_ack = ack
    if bins:
        lo, hi_b = min(bins), max(bins)
        series = [(b * bin_s, 8 * bins.get(b, 0) / bin_s / 1e6) for b in range(lo, hi_b + 1)]
    else:
        series = []
    before = [m for t, m in series if -3.0 <= t < -0.2]
    after = [m for t, m in series if t >= 3.0][:-2] if series else []
    mb, ma = median(before), median(after)
    around = [m for t, m in series if 0 <= t < 2.0]
    # the dip: the first bin after T0 below half the level before; recovery: from
    # there, the first point after which goodput stays >= 80% for 100 ms
    dip = recovery = None
    if mb:
        win = max(1, int(round(0.1 / bin_s)))
        for k, (t, m) in enumerate(series):
            if t < 0:
                continue
            if dip is None:
                if m < 0.5 * mb:
                    dip = t
            elif all(x >= 0.8 * mb for _, x in series[k:k + win]):
                recovery = t
                break

    def ms(t):
        return None if t is None else round(1000 * (t - t0), 1)

    rtt_b = [v for t, v in rtt if t < t0 - 0.2]
    rtt_a = [v for t, v in rtt if t > t0 + 3]
    rtt_sw = [v for t, v in rtt if t0 <= t <= t0 + 3]
    return {
        "direction": "uplink (UE sends)" if ue_sends else "downlink (server sends)",
        "mbps_before": round(mb, 2) if mb is not None else None,
        "mbps_after": round(ma, 2) if ma is not None else None,
        "mbps_min_around_t0": round(min(around), 2) if around else None,
        "dip_start_ms": round(1000 * dip, 1) if dip is not None else None,
        "recovery_ms": round(1000 * recovery, 1) if recovery is not None else (None if dip is not None else 0.0),
        "stall_ms": round(1000 * stall, 1),
        "stall_start_ms": ms(stall_at),
        "retransmissions": retrans,
        "first_retrans_after_t0_ms": ms(first_rt),
        "dupacks": dupacks,
        "rtt_before_ms": round(median(rtt_b), 2) if rtt_b else None,
        "rtt_after_ms": round(median(rtt_a), 2) if rtt_a else None,
        "rtt_max_switch_ms": round(max(rtt_sw), 2) if rtt_sw else None,
        "_series": series,
        "_rtt": [(round(t - t0, 4), v) for t, v in rtt],
    }


def iperf_summary(path):
    with open(path) as f:
        txt = f.read()
    try:
        d = json.loads(txt)
    except ValueError:
        return {"iperf_completed": False, "iperf_error": "no JSON output (iperf3 failed to start?)"}
    iv = d.get("intervals", [])
    planned = d.get("start", {}).get("test_start", {}).get("duration")
    ran = iv[-1]["sum"]["end"] if iv else 0.0
    sent = d.get("end", {}).get("sum_sent", {})
    return {"iperf_completed": "error" not in d and planned is not None and ran >= planned - 0.5,
            "iperf_error": d.get("error"), "iperf_retransmits": sent.get("retransmits")}


def plot(res, out, window_ms=(1000, 3000)):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, (a1, a2) = plt.subplots(2, 1, sharex=True, figsize=(8, 5))
    lo, hi = -window_ms[0] / 1000, window_ms[1] / 1000
    s = [(t, m) for t, m in res["_series"] if lo <= t <= hi]
    a1.step([1000 * t for t, _ in s], [m for _, m in s], where="post")
    a1.set_ylabel("goodput (Mbit/s)")
    r = [(t, v) for t, v in res["_rtt"] if lo <= t <= hi]
    if r:
        a2.scatter([1000 * t for t, _ in r], [v for _, v in r], s=2)
    a2.set_ylabel("RTT (ms)")
    a2.set_xlabel("time relative to T0 (ms)")
    for a in (a1, a2):
        a.axvline(0, color="grey", lw=0.8, ls="--")
    fig.tight_layout()
    fig.savefig(out, dpi=150)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap")
    ap.add_argument("--t0", type=float, required=True, help="takeover time, seconds since the epoch")
    ap.add_argument("--iperf", help="iperf3 -J output of the same test")
    ap.add_argument("--plot")
    ap.add_argument("--window-ms", default="1000,3000", help="plot range around T0: before,after (ms)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    res = analyze(tcp_segments(a.pcap), a.t0)
    if a.iperf:
        res.update(iperf_summary(a.iperf))
    if a.plot:
        plot(res, a.plot, [float(x) for x in a.window_ms.split(",")])
    pub = {k: v for k, v in res.items() if not k.startswith("_")}
    if a.json:
        print(json.dumps(pub))
        return
    print("TCP %s; times in ms relative to T0" % pub["direction"])
    print("  goodput: %s Mbit/s before, %s after; minimum around the switch %s; dip from %s, recovered at %s" % (
        pub["mbps_before"], pub["mbps_after"], pub["mbps_min_around_t0"], pub["dip_start_ms"], pub["recovery_ms"]))
    print("  longest stall: %s ms, from %s" % (pub["stall_ms"], pub["stall_start_ms"]))
    print("  retransmissions: %d (first after T0 at %s); duplicate ACKs: %d" % (
        pub["retransmissions"], pub["first_retrans_after_t0_ms"], pub["dupacks"]))
    print("  RTT: %s ms before, %s after, max around the switch %s" % (
        pub["rtt_before_ms"], pub["rtt_after_ms"], pub["rtt_max_switch_ms"]))
    if a.iperf:
        print("  iperf3: %s%s, its retransmit count %s" % (
            "completed" if pub["iperf_completed"] else "BROKEN",
            "" if not pub.get("iperf_error") else " (%s)" % pub["iperf_error"], pub.get("iperf_retransmits")))
    if a.plot:
        print("plot: %s" % a.plot)


if __name__ == "__main__":
    main()
