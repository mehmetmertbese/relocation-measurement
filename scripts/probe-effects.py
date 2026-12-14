#!/usr/bin/env python3
"""What did the cutover do to the traffic? Analyzes a probe.py --log file.

    probe-effects.py probe.csv [--t0 EPOCH | --roles u17-roles.log] [--plot out.png] [--bin-ms 10] [--window-ms 200,800]

Reports, relative to T0 (set-role.sh takeover; default: the middle of the run):

  loss          packets lost, the lost window (first to last lost packet, by
                send time) and the longest run of consecutive losses
  RTT           median before and after (the path length changes), the worst
                RTT during the transition, and when RTT settled at its new level
  reordering    replies that arrived after a reply to a later packet (RFC 4737
                style): count, ratio, and the largest extent in packets. Expected
                when the new path is shorter than the old one (central -> edge):
                new-path replies overtake those still in flight on the old path.
  duplicates    replies that arrived more than once (should be 0: dual-write
                keeps state on both sites, but each packet still takes one path)
  asymmetry     with both sites holding the session, uplink may already use
                the new site while downlink still uses the old one; the RTT
                in between shows this as an intermediate level

--plot draws loss and RTT over time around T0 (needs matplotlib).
The numbers also go to stdout as one JSON line (--json) for scripts.
"""
import argparse
import csv
import json
import statistics
import sys


def load(path):
    rows = []
    with open(path) as f:
        for r in csv.DictReader(f):
            rows.append({
                "seq": int(r["seq"]),
                "sent": float(r["sent"]),
                "received": float(r["received"]) if r["received"] else None,
                "rtt": float(r["rtt_ms"]) if r["rtt_ms"] else None,
                "arrival": int(r["arrival"]) if r["arrival"] else None,
                "copies": int(r["copies"]),
            })
    rows.sort(key=lambda r: r["seq"])
    return rows


def t0_from_roles(path):
    t0 = None
    with open(path) as f:
        for line in f:
            p = line.split()
            if len(p) >= 4 and p[3] == "takeover":
                t0 = float(p[0])
    if t0 is None:
        raise SystemExit("%s: no takeover line" % path)
    return t0


def median(v):
    return statistics.median(v) if v else None


def analyze(rows, t0, settle_window=50):
    n = len(rows)
    lost = [r for r in rows if r["received"] is None]
    # longest run of consecutive lost packets (by seq)
    run = best = 0
    best_end = None
    for r in rows:
        if r["received"] is None:
            run += 1
            if run > best:
                best, best_end = run, r
        else:
            run = 0
    pps = (n - 1) / (rows[-1]["sent"] - rows[0]["sent"]) if n > 1 else 0

    before = [r["rtt"] for r in rows if r["rtt"] is not None and r["sent"] < t0 - 0.2]
    after_all = [r for r in rows if r["rtt"] is not None and r["sent"] > t0]
    # "after" level: the last third of the post-T0 part
    tail = after_all[len(after_all) * 2 // 3:]
    rtt_after = median([r["rtt"] for r in tail])
    rtt_before = median(before)

    # settle time: first time after T0 from which a window of packets all stay
    # within 20% (or 0.2 ms) of the new level
    settle = None
    if rtt_after is not None:
        tol = max(0.2 * rtt_after, 0.2)
        ok = [abs(r["rtt"] - rtt_after) <= tol for r in after_all]
        for i in range(len(ok)):
            if all(ok[i:i + settle_window]):
                settle = after_all[i]["sent"] - t0
                break
    transition = [r["rtt"] for r in after_all if settle is None or r["sent"] - t0 <= settle]

    # reordering: a reply is reordered if a reply to a higher seq arrived before it
    recv = sorted((r for r in rows if r["arrival"] is not None), key=lambda r: r["arrival"])
    max_seq, reordered, extent = -1, [], 0
    for r in recv:
        if r["seq"] < max_seq:
            reordered.append(r)
            # extent: how many later packets got there first
            extent = max(extent, max_seq - r["seq"])
        else:
            max_seq = r["seq"]
    dups = sum(r["copies"] - 1 for r in rows if r["copies"] > 1)

    def rel(t):
        return None if t is None else round(1000 * (t - t0), 3)

    return {
        "packets": n,
        "pps": round(pps, 1),
        "lost": len(lost),
        "lost_first_ms": rel(lost[0]["sent"]) if lost else None,
        "lost_last_ms": rel(lost[-1]["sent"]) if lost else None,
        "longest_loss_run": best,
        "longest_loss_run_ms": round(1000.0 * best / pps, 3) if pps and best else 0.0,
        "longest_loss_run_ends_ms": rel(best_end["sent"]) if best_end else None,
        "rtt_before_ms": round(rtt_before, 3) if rtt_before is not None else None,
        "rtt_after_ms": round(rtt_after, 3) if rtt_after is not None else None,
        "rtt_transition_max_ms": round(max(transition), 3) if transition else None,
        "rtt_settled_ms": round(1000 * settle, 3) if settle is not None else None,
        "reordered": len(reordered),
        "reordered_ratio": round(len(reordered) / max(len(recv), 1), 6),
        "reorder_extent": extent,
        "reordered_first_ms": rel(min(r["sent"] for r in reordered)) if reordered else None,
        "duplicates": dups,
    }


def plot(rows, t0, out, bin_ms, window_ms):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    rows = [r for r in rows if -window_ms[0] <= 1000 * (r["sent"] - t0) <= window_ms[1]]
    xs = [1000 * (r["sent"] - t0) for r in rows if r["rtt"] is not None]
    ys = [r["rtt"] for r in rows if r["rtt"] is not None]
    bins = {}
    for r in rows:
        b = int((1000 * (r["sent"] - t0)) // bin_ms)
        tot, lost = bins.get(b, (0, 0))
        bins[b] = (tot + 1, lost + (r["received"] is None))
    bx = sorted(bins)
    fig, (a1, a2) = plt.subplots(2, 1, sharex=True, figsize=(8, 5))
    a1.scatter(xs, ys, s=2)
    a1.set_ylabel("RTT (ms)")
    a1.axvline(0, color="grey", lw=0.8, ls="--")
    a2.bar([b * bin_ms for b in bx], [100.0 * bins[b][1] / bins[b][0] for b in bx], width=bin_ms, align="edge")
    a2.set_ylim(0, 105)
    a2.set_ylabel("loss per %g ms (%%)" % bin_ms)
    a2.set_xlabel("send time relative to T0 (ms)")
    a2.axvline(0, color="grey", lw=0.8, ls="--")
    fig.tight_layout()
    fig.savefig(out, dpi=150)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("log")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--t0", type=float, help="takeover time, seconds since the epoch")
    g.add_argument("--roles", help="u17-roles.log from the target site (last takeover line = T0)")
    ap.add_argument("--plot")
    ap.add_argument("--bin-ms", type=float, default=10.0)
    ap.add_argument("--window-ms", default="200,800", help="plot range around T0: before,after (ms)")
    ap.add_argument("--json", action="store_true", help="print one JSON line only")
    a = ap.parse_args()

    rows = load(a.log)
    if not rows:
        raise SystemExit("empty log")
    if a.t0:
        t0 = a.t0
    elif a.roles:
        t0 = t0_from_roles(a.roles)
    else:
        t0 = (rows[0]["sent"] + rows[-1]["sent"]) / 2
        print("note: no --t0/--roles; using the middle of the run as T0", file=sys.stderr)
    res = analyze(rows, t0)
    if a.json:
        print(json.dumps(res))
    else:
        print("packets %d at %.0f pps; times in ms relative to T0" % (res["packets"], res["pps"]))
        print("  loss: %d packets%s; longest run %d (%.1f ms)" % (
            res["lost"], "" if not res["lost"] else ", sent between %s and %s" % (res["lost_first_ms"], res["lost_last_ms"]),
            res["longest_loss_run"], res["longest_loss_run_ms"]))
        print("  RTT: %s ms before, %s ms after; worst during the transition %s ms; settled at %s" % (
            res["rtt_before_ms"], res["rtt_after_ms"], res["rtt_transition_max_ms"], res["rtt_settled_ms"]))
        print("  reordering: %d replies (%.4f%%), extent up to %d packets%s" % (
            res["reordered"], 100 * res["reordered_ratio"], res["reorder_extent"],
            "" if not res["reordered"] else ", first at %s" % res["reordered_first_ms"]))
        print("  duplicates: %d" % res["duplicates"])
    if a.plot:
        plot(rows, t0, a.plot, a.bin_ms, [float(x) for x in a.window_ms.split(",")])
        if not a.json:
            print("plot: %s" % a.plot)


if __name__ == "__main__":
    main()
