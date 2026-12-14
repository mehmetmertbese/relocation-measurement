#!/usr/bin/env python3
"""Sample CPU use and energy on this node, for the cost of a migration's overlap.

    sudo power-sample.py --out power.csv [--interval 0.1] [--duration 0]

Writes one row per sample: time (seconds since the epoch), CPU busy fraction
over all cores since the last sample, and the cumulative energy in joules of
each RAPL domain found under /sys/class/powercap (package-N, dram, ...;
counter wrap-around handled). Average power over an interval is the energy
difference divided by the time difference (analyze-cutover.py does this per
migration phase).

RAPL covers CPU packages and DRAM only, not NICs, disks, fans or power-supply
losses: report it as such, and use a wall-power meter for whole-node numbers.
Reading the energy counters needs root. Stops on Ctrl-C/SIGTERM or after
--duration seconds.
"""
import argparse
import glob
import os
import signal
import sys
import time


def rapl_domains():
    doms = []
    for d in sorted(glob.glob("/sys/class/powercap/*")):
        ef, nf = os.path.join(d, "energy_uj"), os.path.join(d, "name")
        if not (os.path.exists(ef) and os.path.exists(nf)):
            continue
        name = open(nf).read().strip()
        # Sub-zones (intel-rapl:0:0 = core, ...) are part of their package; keep
        # them distinct by path so packages and sub-zones aren't summed by mistake.
        label = "%s@%s" % (name, os.path.basename(d))
        rng = os.path.join(d, "max_energy_range_uj")
        maxr = int(open(rng).read()) if os.path.exists(rng) else 2 ** 32
        try:
            int(open(ef).read())
        except OSError:
            continue  # not readable (not root?)
        doms.append((label, ef, maxr))
    return doms


def cpu_times():
    with open("/proc/stat") as f:
        v = [int(x) for x in f.readline().split()[1:]]
    idle = v[3] + (v[4] if len(v) > 4 else 0)  # idle + iowait
    return sum(v), idle


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True)
    ap.add_argument("--interval", type=float, default=0.1)
    ap.add_argument("--duration", type=float, default=0, help="seconds (0 = until stopped)")
    a = ap.parse_args()

    doms = rapl_domains()
    if not doms:
        print("note: no readable RAPL counters (not root, or no powercap support); CPU only", file=sys.stderr)
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))

    last = {lbl: int(open(ef).read()) for lbl, ef, _ in doms}
    acc = {lbl: 0.0 for lbl, _, _ in doms}
    tot0, idle0 = cpu_times()
    t_end = time.time() + a.duration if a.duration else None
    with open(a.out, "w") as f:
        f.write("time,cpu_busy" + "".join(",%s_j" % lbl for lbl, _, _ in doms) + "\n")
        nxt = time.monotonic()
        while not stop and (t_end is None or time.time() < t_end):
            nxt += a.interval
            time.sleep(max(0.0, nxt - time.monotonic()))
            now = time.time()
            tot, idle = cpu_times()
            busy = 1.0 - (idle - idle0) / (tot - tot0) if tot > tot0 else 0.0
            tot0, idle0 = tot, idle
            row = ["%.6f" % now, "%.4f" % busy]
            for lbl, ef, maxr in doms:
                v = int(open(ef).read())
                d = v - last[lbl]
                if d < 0:
                    d += maxr  # wrapped
                last[lbl] = v
                acc[lbl] += d / 1e6
                row.append("%.6f" % acc[lbl])
            f.write(",".join(row) + "\n")
            f.flush()


if __name__ == "__main__":
    main()
