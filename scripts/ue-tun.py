#!/usr/bin/env python3
"""A UE with a real IP stack, for TCP tests through U17 (run on the gNB node).

Creates network namespace "ue" with a TUN device ue0 that carries the
session's UE address, and tunnels it as GTP-U: packets the UE sends go to
U17's N3 address 10.30.17.1 with the session's uplink TEID; downlink GTP-U
for the UE's address comes back out of ue0. Anything that runs in the
namespace then talks to the data network through the UPF (and the site's
NAT, if enabled), e.g.

    sudo ./ue-tun.py --session 1 &
    sudo ip netns exec ue iperf3 -c 10.60.0.2 -t 60 -b 20M -i 0.1 -J >flow.json
    ./tcp-stall.py flow.json

It binds the gNB's GTP-U port (10.31.0.2:2152), like probe.py, so the two
can't run at the same time. Ctrl-C removes the namespace.
"""
import argparse
import fcntl
import json
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from probe import find_node  # noqa: E402

GTP_PORT = 2152
TUNSETIFF = 0x400454CA
IFF_TUN, IFF_NO_PI = 0x0001, 0x1000


def session(proxy, index):
    try:
        sessions = json.load(urllib.request.urlopen(proxy + "/v1/sessions", timeout=3))
    except OSError as e:
        raise SystemExit("cannot reach the proxy at %s (%s); pass --proxy or --teid/--ue" % (proxy, e))
    if len(sessions) <= index:
        raise SystemExit("the proxy has %d sessions; run sessions.sh create first" % len(sessions))
    pdrs = sessions[index]["rules"]["pdrs"]
    ul = next(p for p in pdrs if p.get("source") == "access")
    ue = ul.get("ue_ip") or next((p["ue_ip"] for p in pdrs if p.get("ue_ip")), None)
    return ul["teid"], ue


def gtp_inner(data):
    """Inner IP packet of a G-PDU, or None."""
    if len(data) < 8 or data[1] != 0xFF:
        return None
    flags, off = data[0], 8
    if flags & 0x07:
        off = 12
        if flags & 0x04:  # extension headers
            nxt = data[11]
            while nxt:
                if len(data) <= off:
                    return None
                ln = data[off] * 4
                if ln == 0 or len(data) < off + ln:
                    return None
                nxt = data[off + ln - 1]
                off += ln
    return data[off:]


def sh(*cmd):
    subprocess.run(cmd, check=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--session", type=int, default=0, help="index into the proxy's /v1/sessions")
    ap.add_argument("--proxy", help="proxy status API (default: the core node)")
    ap.add_argument("--teid", type=lambda v: int(v, 0), help="uplink TEID (with --ue: don't ask the proxy)")
    ap.add_argument("--ue", help="UE IP address")
    ap.add_argument("--gnb", default="10.31.0.2")
    ap.add_argument("--n3", default="10.30.17.1")
    ap.add_argument("--netns", default="ue")
    ap.add_argument("--mtu", type=int, default=1400,
                    help="UE MTU; leaves room for GTP-U (36 B) and two MPLS labels on 1500-byte links")
    a = ap.parse_args()

    if a.teid is not None and a.ue:
        teid, ue = a.teid, a.ue
    else:
        teid, ue = session(a.proxy or "http://%s:8081" % find_node("core"), a.session)
    if not ue:
        raise SystemExit("no UE IP in this session")

    subprocess.run(["ip", "netns", "del", a.netns], stderr=subprocess.DEVNULL)
    sh("ip", "netns", "add", a.netns)
    tun = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(tun, TUNSETIFF, struct.pack("16sH", b"ue0", IFF_TUN | IFF_NO_PI))
    sh("ip", "link", "set", "ue0", "netns", a.netns)   # the open fd keeps working
    ns = ["ip", "-n", a.netns]
    sh(*ns, "link", "set", "lo", "up")
    sh(*ns, "addr", "add", ue + "/32", "dev", "ue0")
    sh(*ns, "link", "set", "ue0", "mtu", str(a.mtu), "up")
    sh(*ns, "route", "add", "default", "dev", "ue0")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((a.gnb, GTP_PORT))
    ue_b = socket.inet_aton(ue)
    hdr = struct.Struct("!BBHI")
    print("UE %s in netns %s, UL TEID %#x -> %s; Ctrl-C to stop" % (ue, a.netns, teid, a.n3), flush=True)

    def stop(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop)

    up = down = 0
    try:
        while True:
            r, _, _ = select.select([tun, sock], [], [])
            if tun in r:
                pkt = os.read(tun, 65535)
                sock.sendto(hdr.pack(0x30, 0xFF, len(pkt), teid) + pkt, (a.n3, GTP_PORT))
                up += 1
            if sock in r:
                data, _ = sock.recvfrom(65535)
                inner = gtp_inner(data)
                if inner and len(inner) >= 20 and inner[16:20] == ue_b:
                    os.write(tun, inner)
                    down += 1
    except KeyboardInterrupt:
        pass
    finally:
        subprocess.run(["ip", "netns", "del", a.netns], stderr=subprocess.DEVNULL)
        print("\nuplink %d packets, downlink %d packets" % (up, down))


if __name__ == "__main__":
    main()
