#!/usr/bin/env python3
"""Prefix every line from stdin with the current time (seconds since the epoch).

    ip monitor route | ts-lines.py > fib.log
"""
import sys
import time

for line in sys.stdin:
    sys.stdout.write("%.6f %s" % (time.time(), line))
    sys.stdout.flush()
