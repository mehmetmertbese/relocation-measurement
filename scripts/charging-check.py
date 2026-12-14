#!/usr/bin/env python3
"""Did charging survive the move? Compares the usage the SMF was told with the
traffic probe.py actually sent through the session.

    charging-check.py --probe probe.csv --usage usage.json [--t0 EPOCH] [--json]
    charging-check.py --probe probe.csv --proxy http://localhost:8081 --session 0

usage.json is the proxy's usage ledger for the probe's session
(GET /v1/usage/log?session=<proxy SEID>; measure-cutover.sh saves it per run).
With --proxy it is fetched live; wait at least two reporting periods (2 s)
after the probe ends, so the last reports and carried-over usage are in.

The UPF reports bytes, not packets, so the bytes per probe packet are
calibrated from the reports that lie wholly before T0 (or given with
--ul-bytes/--dl-bytes). Then, over all reports that overlap the probe run:

  expected   probe packets sent (uplink) and received (downlink) x bytes/packet
  to SMF     what the SMF was told, after the proxy's carry-over
  from UPFs  what each UPF reported to the proxy (forwarded, carried or absorbed)
  error      to SMF - expected, also in packets: lost charging if negative,
             double charging if positive

and per report around T0, so a mismatch can be placed in time. Downlink
packets lost between the UPF and the gNB are counted by the UPF but not
received by the probe; with zero probe loss there are none.

Requires the UPF's usage reporting (setup-site.sh enables it) and pfcpsim
with its URR linked to the PDRs (patches/pfcpsim-urr.patch).
"""
import argparse
import bisect
import csv
import datetime as dt
import json
import sys
import urllib.request


def parse_iso(v):
    """Seconds since the epoch from an RFC 3339 time as Go writes it (nanoseconds,
    "Z" or an offset); Python 3.10's fromisoformat accepts neither."""
    if not v:
        return None
    import re
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)?$", v)
    if not m:
        raise ValueError("bad time %r" % v)
    frac = (m.group(2) or ".0")[1:7].ljust(6, "0")
    tz = m.group(3) or "Z"
    tz = "+00:00" if tz == "Z" else tz
    return dt.datetime.fromisoformat("%s.%s%s" % (m.group(1), frac, tz)).timestamp()


parse_time = parse_iso


def load_probe(path):
    sent, recv = [], []
    with open(path) as f:
        for r in csv.DictReader(f):
            sent.append(float(r["sent"]))
            if r["received"]:
                recv.append(float(r["received"]))
    sent.sort()
    recv.sort()
    return sent, recv


def count_in(times, a, b):
    return bisect.bisect_left(times, b) - bisect.bisect_left(times, a)


def fetch(url):
    with urllib.request.urlopen(url, timeout=5) as r:
        return json.load(r)


def analyze(sent, recv, entries, t0=None, ul_size=None, dl_size=None):
    if not sent:
        raise SystemExit("the probe log is empty")
    p0, p1 = sent[0], sent[-1]
    if t0 is None:
        t0 = (p0 + p1) / 2
    reps = []
    for e in entries:
        s, en = parse_time(e.get("start")), parse_time(e.get("end"))
        if s is None or en is None:
            continue
        reps.append(dict(e, s=s, e=en))
    to_smf = [r for r in reps if r["dir"] == "smf" and r["e"] > p0 - 0.5]
    from_upf = [r for r in reps if r["dir"] == "upf" and r["e"] > p0 - 0.5]
    if not to_smf:
        raise SystemExit("no usage reports to the SMF during the probe run: is usage reporting on "
                         "(UPF enable_usage_reporting, pfcpsim URR patch)?")

    # calibrate bytes per packet on reports wholly before T0 (and inside the run)
    calib = [r for r in to_smf if r["e"] <= t0 - 0.05 and r["s"] >= p0]
    if ul_size is None or dl_size is None:
        n_ul = sum(count_in(sent, r["s"], r["e"]) for r in calib)
        n_dl = sum(count_in(recv, r["s"], r["e"]) for r in calib)
        b_ul = sum(r["ul_bytes"] for r in calib)
        b_dl = sum(r["dl_bytes"] for r in calib)
        if ul_size is None:
            ul_size = round(b_ul / n_ul) if n_ul else None
        if dl_size is None:
            dl_size = round(b_dl / n_dl) if n_dl else None
        if not ul_size or not dl_size:
            raise SystemExit("cannot calibrate bytes per packet: no reports wholly before T0; run the probe "
                             "longer before the takeover, or give --ul-bytes/--dl-bytes")

    smf_ul = sum(r["ul_bytes"] for r in to_smf)
    smf_dl = sum(r["dl_bytes"] for r in to_smf)
    upf = {}
    for r in from_upf:
        u = upf.setdefault(r.get("upf", "?"), {"ul_bytes": 0, "dl_bytes": 0, "reports": 0})
        u["ul_bytes"] += r["ul_bytes"]
        u["dl_bytes"] += r["dl_bytes"]
        u["reports"] += 1
    exp_ul, exp_dl = len(sent) * ul_size, len(recv) * dl_size

    window = []
    for r in sorted(to_smf, key=lambda r: r["s"]):
        if r["e"] < t0 - 2 or r["s"] > t0 + 4:
            continue
        nu, nd = count_in(sent, r["s"], r["e"]), count_in(recv, r["s"], r["e"])
        window.append({
            "start_ms": round(1000 * (r["s"] - t0)), "end_ms": round(1000 * (r["e"] - t0)),
            "msg": r["msg"], "phase": r.get("phase", ""),
            "ul_pkts_reported": round(r["ul_bytes"] / ul_size, 1), "ul_pkts_sent": nu,
            "dl_pkts_reported": round(r["dl_bytes"] / dl_size, 1), "dl_pkts_received": nd,
        })
    return {
        "ul_bytes_per_packet": ul_size, "dl_bytes_per_packet": dl_size,
        "probe_sent": len(sent), "probe_received": len(recv),
        "smf_ul_bytes": smf_ul, "smf_dl_bytes": smf_dl,
        "expected_ul_bytes": exp_ul, "expected_dl_bytes": exp_dl,
        "ul_error_packets": round((smf_ul - exp_ul) / ul_size, 1),
        "dl_error_packets": round((smf_dl - exp_dl) / dl_size, 1),
        "upf_total_ul_bytes": sum(u["ul_bytes"] for u in upf.values()),
        "upf_total_dl_bytes": sum(u["dl_bytes"] for u in upf.values()),
        "proxy_loss_bytes": (sum(u["ul_bytes"] + u["dl_bytes"] for u in upf.values()) - smf_ul - smf_dl),
        "by_upf": upf,
        "reports_to_smf": len(to_smf),
        "around_t0": window,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--probe", required=True, help="probe.py --log file")
    ap.add_argument("--usage", help="usage ledger JSON (GET /v1/usage/log?session=...)")
    ap.add_argument("--proxy", help="fetch the ledger live, e.g. http://localhost:8081")
    ap.add_argument("--session", type=int, default=0, help="with --proxy: the probe's session index")
    ap.add_argument("--t0", type=float, help="takeover time (default: middle of the probe run)")
    ap.add_argument("--ul-bytes", type=int, help="bytes the UPF counts per uplink probe packet")
    ap.add_argument("--dl-bytes", type=int, help="bytes the UPF counts per downlink probe packet")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    sent, recv = load_probe(a.probe)
    if a.usage:
        with open(a.usage) as f:
            entries = json.load(f) or []
    elif a.proxy:
        sessions = fetch(a.proxy + "/v1/sessions")
        if len(sessions) <= a.session:
            raise SystemExit("the proxy has %d sessions" % len(sessions))
        sid = sessions[a.session]["proxy_seid"]
        entries = fetch("%s/v1/usage/log?session=%s&since=%f" % (a.proxy, sid, sent[0] - 5)) or []
    else:
        raise SystemExit("give --usage or --proxy")
    r = analyze(sent, recv, entries, a.t0, a.ul_bytes, a.dl_bytes)
    if a.json:
        print(json.dumps(r))
        return
    print("bytes per probe packet: uplink %s, downlink %s (calibrated before T0 unless given)" % (
        r["ul_bytes_per_packet"], r["dl_bytes_per_packet"]))
    print("probe: %d sent, %d received" % (r["probe_sent"], r["probe_received"]))
    print("uplink:   SMF told %d B, expected %d B -> error %+.1f packets" % (
        r["smf_ul_bytes"], r["expected_ul_bytes"], r["ul_error_packets"]))
    print("downlink: SMF told %d B, expected %d B -> error %+.1f packets" % (
        r["smf_dl_bytes"], r["expected_dl_bytes"], r["dl_error_packets"]))
    print("UPFs reported %d B in total; the proxy passed on all but %d B" % (
        r["upf_total_ul_bytes"] + r["upf_total_dl_bytes"], r["proxy_loss_bytes"]))
    for name, u in sorted(r["by_upf"].items()):
        print("  %-14s %3d reports, UL %d B, DL %d B" % (name, u["reports"], u["ul_bytes"], u["dl_bytes"]))
    if r["around_t0"]:
        print("reports to the SMF around T0 (ms; packets = bytes / bytes per packet):")
        print("  %8s %8s %-13s %-10s %10s %8s %10s %8s" % ("start", "end", "message", "phase", "UL rep", "UL sent", "DL rep", "DL recv"))
        for w in r["around_t0"]:
            print("  %8d %8d %-13s %-10s %10.1f %8d %10.1f %8d" % (
                w["start_ms"], w["end_ms"], w["msg"], w["phase"] or "-", w["ul_pkts_reported"], w["ul_pkts_sent"],
                w["dl_pkts_reported"], w["dl_pkts_received"]))
        print("  (a report's packets can differ from its window by the ones that were carried over into it)")


if __name__ == "__main__":
    sys.exit(main())
