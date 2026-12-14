#!/usr/bin/env python3
"""Did a TCP flow survive a move, and how long did it stall?

    tcp-stall.py flow.json [more.json ...]

Reads iperf3 JSON output (run with -J and a short interval, e.g. -i 0.1) and
prints, per file: whether the test ran to the end, the longest stretch of
intervals with no bytes delivered, retransmissions, and mean throughput.
A flow broken by the move (e.g. NAT state lost: new source port, the server
answers with RST) ends early with an error, or stalls until the end.
"""
import json
import sys


def analyze(path):
    with open(path) as f:
        d = json.load(f)
    iv = [i["sum"] for i in d.get("intervals", [])]
    longest = cur = 0.0
    stall_at = start = None
    for s in iv:
        if s.get("bytes", 0) == 0:
            if cur == 0:
                start = s["start"]
            cur += s["end"] - s["start"]
            if cur > longest:
                longest, stall_at = cur, start
        else:
            cur = 0.0
    end = d.get("end", {})
    sent = end.get("sum_sent", {})
    planned = d.get("start", {}).get("test_start", {}).get("duration")
    ran = iv[-1]["end"] if iv else 0.0
    return {
        "file": path,
        "error": d.get("error"),
        "completed": "error" not in d and planned is not None and ran >= planned - 0.5,
        "ran_s": round(ran, 2),
        "longest_stall_s": round(longest, 2),
        "stall_starts_at_s": stall_at,
        "retransmits": sent.get("retransmits"),
        "mbps": round(sent.get("bits_per_second", 0) / 1e6, 2),
    }


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    for p in sys.argv[1:]:
        r = analyze(p)
        print("%s: %s, ran %.1f s, longest stall %.2f s%s, retransmits %s, %.2f Mbit/s%s" % (
            r["file"], "completed" if r["completed"] else "BROKEN", r["ran_s"], r["longest_stall_s"],
            " (from t=%.1f s)" % r["stall_starts_at_s"] if r["stall_starts_at_s"] is not None else "",
            r["retransmits"], r["mbps"], "; error: " + r["error"] if r["error"] else ""))


if __name__ == "__main__":
    main()
