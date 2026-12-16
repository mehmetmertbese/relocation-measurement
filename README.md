# relocation-testbed: U17 relocation over SR-MPLS with a PFCP proxy

One CloudLab profile combining the two parts of the work:

- **Transport:** the active site is chosen by BGP role communities over an
  SR-MPLS L3VPN.
- **Control plane:** a PFCP (N4) proxy presents U17 as one logical UPF to the
  SMF.

```
 gnb ── agg-pe ── edge-dc-pe ── edge-site (U17: BESS + FRR)
10.31.0.2  │ (N3)    (N3, N6, N4)
           │
         core-p  (P + VPNv4 RR, 10.255.0.1)
          │    \
          │     central-dc-pe ── central-site (U17: BESS + FRR)
          │     (N3, N6, N4)  └─ core (pfcpsim + pfcp-proxy, 10.40.0.2)
          │
        dn-pe (VRF N6) ── dn-host 10.60.0.2
```

The edge DC hangs off `agg-pe`, one hop from the gNB side. The central DC
and the DN are behind `core-p`, so central is always the longer path, as in
a real edge deployment.

## Address plan

| | Address | Notes |
|---|---|---|
| Loopbacks | 10.255.0.N/32, SID index N (label 16000+N) | 1 core-p, 2 agg-pe, 3 edge-dc-pe, 4 central-dc-pe, 5 dn-pe |
| Core links | 10.0.XY.0/31, X < Y: X .1, Y .0 | core-p–agg-pe 10.0.12, agg-pe–edge-dc-pe 10.0.23, core-p–central-dc-pe 10.0.14, core-p–dn-pe 10.0.15; IS-IS L2, SR-MPLS |
| VRFs | N3 = table/RT 103, N4 = 104, N6 = 106 | RD `<loopback>:<table>` |
| gNB link | 10.31.0.0/30 | agg-pe .1 (VRF N3), gnb .2 = GTP-U endpoint |
| DN link | 10.60.0.0/30 | dn-pe .1 (VRF N6), dn-host .2 (UDP echo :9000) |
| Core link | 10.40.0.0/30 | central-dc-pe .1 (VRF N4), core .2 = proxy N4 |
| Site links | 192.168.SV.0/30, PE .1, site .2 | S = 1 edge, 2 central; V = 3 N3, 6 N6, 4 N4 |
| U17 | N3 10.30.17.1/32, UE pool 10.100.17.0/28 | announced by **both** sites, AS 65100 |
| UPF N4 | edge 192.168.14.2, central 192.168.24.2 | unique per site; reached through VRF N4 |
| U17 public block (NAT) | 198.51.100.16/28 | announced with the unit on N6 by both sites (parameter `nat`) |
| Sync link (NAT) | 10.77.0.0/30 | edge-site .1, central-site .2; conntrackd, parameter `nat` |

**Role ladder.** Each site tags its announcements with the large community
`65000:1:<role>` plus `65000:4:17` (the unit tag). The DC-PEs map the role to
LOCAL_PREF: takeover 300, primary 200, backup 100. At boot, edge is primary
and central is backup.

## How a site works

On `edge-site` and `central-site`, the three site links are moved into the
UPF's `pause` network namespace, as upstream `docker_setup.sh` does for
af_packet mode. That namespace holds:

- **BESS-UPF**: `bess`, `bess-pfcp`, `bess-routectl`, and `bess-web` (the GUI on :8000).
- **An FRR instance** (pathspace `u17`, AS 65100). It peers with the DC-PE on
  the N3 and N6 links, announces 10.30.17.1/32 and the UE pool with the
  site's role, and learns the gNB and DN routes. `bess-routectl` copies those
  routes into BESS, so BESS's next hops come from BGP. There are no static
  routes apart from the one to the proxy over N4.

The N3 link carries 10.30.17.1 as its first address, which is the address
pfcpiface uses as N3, and 192.168.S3.2 for the BGP session.

**With NAT** (profile parameter `nat`, on by default), N6 goes through a
second namespace, `u17nat`, before it leaves the site:

```
pause:  BESS + FRR ── n6upf 192.168.S6.2 ══veth══ n6nat ─┐
u17nat:                                                br-n6 ── N6 link ── DC-PE
                                       iptables NAT on the bridge (br_netfilter)
                                       conntrackd on the sync link 10.77.0.S
```

BESS and FRR use the veth `n6upf` with the same address and BGP peer as the
N6 link had, so nothing else changes. The bridge translates the UE pool to
U17's public block 198.51.100.16/28 on the way out; the block is announced
with the unit, so a takeover moves it along with the UE pool and the N3
address. (The NAT can't sit in the UPF's own namespace: BESS sends with
AF_PACKET, which bypasses netfilter.)

## Deploying

1. Push this directory to a public GitHub repository.
2. In CloudLab, create a profile from it (Experiments → Create Experiment
   Profile → Git Repo).
3. Instantiate. The parameters are:
   - **Node types** (group): **gnbHwtype**, **routerHwtype** (core-p and the
     four PEs), **siteHwtype** (edge-site and central-site, the UPF and later
     DPDK nodes), **coreHwtype** (SMF and proxy) and **dnhostHwtype**. Empty
     means "use **hwtype**", the default type, and an empty hwtype means any
     type.
   - **Per-node type overrides** (advanced group): `hw_core_p`, `hw_agg_pe`,
     `hw_edge_dc_pe`, `hw_central_dc_pe`, `hw_dn_pe`, `hw_edge_site` and
     `hw_central_site` override the router or site type for one node, e.g. a
     bigger machine for central-site only.
     Precedence per node: **pinNodes** > per-node override > role type > hwtype.
   - **pinNodes**: pin roles to specific machines, e.g.
     `edge-site=pc705,central-site=pc706,core=pc710`. A pinned machine fixes
     its own hardware type. Unknown node names, malformed entries and a
     machine used twice are rejected when you instantiate.
   - **upfRef**: the omec-project/upf git ref to build.
   - **autoStart**.
   - **multiplex** (advanced, on by default): every link becomes a VLAN, so
     each node needs only one experiment port.

Watch the setup with `tail -f /local/logs/setup.log`. Each node creates
`/local/setup.done` when it has finished. The sites take 20–40 minutes to
build the BESS images; the other nodes take a few minutes.

## Checks, in order

```
# any router: IS-IS adjacencies, SR labels, VPNv4
sudo vtysh -c "show isis neighbor" -c "show mpls table" -c "show bgp ipv4 vpn summary"
# a DC-PE: which site wins for U17
sudo /local/repository/scripts/show-u17.sh
# a site: containers, namespace routes, BGP
sudo /local/repository/scripts/run-upf.sh status
# core: both UPFs associated with the proxy over VRF N4
curl -s localhost:8081/v1/upfs
# a site, with NAT: mode, rules, conntrackd caches; the sync link to the other site
sudo /local/repository/scripts/nat-mode.sh status
sudo ip netns exec u17nat ping -c 2 10.77.0.2            # from edge-site (10.77.0.1 from central)
# dn-pe: the public block is learned from the active site
sudo vtysh -c "show bgp vrf N6 ipv4 unicast 198.51.100.16/28"
```

## Test 1: pass-through over the transport

```
# core
sudo /local/repository/scripts/sessions.sh create 4      # Establishment + Modification (gNB tunnel)
/local/repository/scripts/sessions.sh show               # 4 sessions, edge-site:active, dl-teid set
# gnb
sudo /local/repository/scripts/probe.py --duration 10    # GTP-U through the active site
```

## Test 2: migration with transport cutover

```
# any PE: watch the transport
sudo /local/repository/scripts/show-u17.sh --watch
# gnb: traffic through U17
sudo /local/repository/scripts/probe.py --pps 1000
# core: copy all sessions to central (replay + dual-write)
sudo /local/repository/scripts/migrate.sh prepare central-site
sudo /local/repository/scripts/migrate.sh wait          # shows replay_seconds
# central-site: move the transport
sudo /local/repository/scripts/set-role.sh takeover
# core: make central active, drain and delete the copies on edge
sudo /local/repository/scripts/migrate.sh commit
sudo /local/repository/scripts/migrate.sh status        # drain_seconds
# tidy up the roles (no traffic change)
#   edge-site:    set-role.sh backup
#   central-site: set-role.sh primary
```

`probe.py`'s longest gap is the outage the UE sees. During that time, the
copy on central already holds every session, so the gap should be only the
BGP convergence. `/var/log/u17-roles.log` on central-site has the cutover
timestamp to line it up with.

To go back, run the same steps with `edge-site` as the target. To cancel
before the cutover, run `migrate.sh abort`.

## Test 3: measuring the cutover

`measure-cutover.sh` (on core, as your own user) repeats the cutover and
records, per run, when each step happened, in milliseconds after T0 (the
start of `set-role.sh takeover` on the target site):

- the BGP UPDATEs: site → its DC-PE → route reflector (core-p) → agg-pe and dn-pe;
- the kernel FIB change on agg-pe (10.30.17.1, VRF N3) and dn-pe (UE pool, VRF N6);
- the data-plane switch: the last probe packet to the old site and the first to
  the new one, uplink on agg-pe's two core-facing links and downlink on dn-pe's
  core link (by outer label: 16003 = edge-dc-pe, 16004 = central-dc-pe).
  The switch gap is measured on one router's clock, so it doesn't depend on clock sync;
- probe.py loss and longest gap on the gNB, and each node's NTP/chrony offset;
- the effects on the probe traffic, from its per-packet log (`probe.csv`):
  RTT before and after (the path length changes), when RTT settled, replies
  that arrived out of order (expected when moving to the shorter path,
  central → edge) and duplicates;
- **charging**: what the SMF was told for the probe's session against what the
  probe sent, as an error in packets per direction (`charging-check.py` on the
  proxy's usage ledger), and whether the proxy passed on everything the UPFs
  reported. Needs usage reporting: the sites enable it in upf.jsonc, and
  pfcpsim is built with `patches/pfcpsim-urr.patch`, which links its periodic
  URR to the session's PDRs (upstream pfcpsim creates URRs but links none);
- **N4 latency** of Modifications (all sessions every 0.5 s, in dual mode)
  before the migration and during dual-write, from the proxy's records;
- **the cost of the overlap**: RAPL power (packages + DRAM) and CPU of both
  sites before the migration and while both hold the sessions, and the extra
  energy of that overlap (`power-sample.py` on the sites). RAPL leaves out
  NICs, disks, fans and power-supply losses; a wall meter gives whole-node numbers.

```
# once, on core: let it ssh to the other nodes (home directories are shared on most clusters)
ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519 && cat ~/.ssh/id_ed25519.pub >>~/.ssh/authorized_keys

/local/repository/scripts/sessions.sh create 1          # if there are no sessions yet
/local/repository/scripts/measure-cutover.sh --mode dual --runs 30 --pps 5000
/local/repository/scripts/measure-cutover.sh --mode none --runs 30 --pps 5000
/local/repository/scripts/analyze-cutover.py summary ~/cutover-results/cutover.csv
```

`--mode dual` is the full migration (replay, dual-write, takeover, commit),
alternating direction; probe loss should stay at zero. `--mode none` moves
only the transport, to a site without the sessions, and back: its probe loss
is the baseline window that dual-write hides. Each run leaves a directory
under `~/cutover-results/` with the raw captures, so a run can be re-analyzed
with `analyze-cutover.py run <dir>`.

Before comparing numbers, check the BGP timers (`show bgp neighbors` →
"advertisement runs"); the PE–site sessions use `advertisement-interval 0`.

### TCP through the cutover

`--traffic tcp` runs a real TCP flow instead of the probe: `ue-tun.py` puts a
session's UE address (default session 1) into a namespace `ue` on the gNB,
iperf3 sends to the DN through it, and tcpdump captures the UE's side. Per
run, `tcp-effects.py` reports whether the flow completed, the longest stall
(no ACK progress with data outstanding) and when it started, the goodput dip
and recovery (20 ms bins), retransmissions, duplicate ACKs and the RTT at the
switch; the columns are `tcp_*` in cutover.csv, and the summary groups runs by
traffic type.

```
/local/repository/scripts/measure-cutover.sh --mode dual --traffic tcp --runs 30
/local/repository/scripts/measure-cutover.sh --mode none --traffic tcp --runs 30   # baseline
# downlink TCP (the DN sends): add --tcp-reverse; rate: --tcp-rate 20M (default)
# one run in detail:
/local/repository/scripts/tcp-effects.py <run>/gnb/ue.pcap --t0 <T0> --iperf <run>/gnb/iperf.json --plot tcp.png
```

Keep `--tcp-rate` well below what `ue-tun.py` carries (measure it once with
`ip netns exec ue iperf3 -c 10.60.0.2 -t 10`), so a stall comes from the switch,
not from a saturated tunnel. The iperf3 server on dn-host is restarted before
each run (an aborted test leaves it refusing new clients). With the N4 load
on, the TCP session is modified every 0.5 s too; use `--no-n4-load` to see
the switch alone. For TCP with NAT, set the mode on both sites first
(`nat-mode.sh sync|independent|deterministic`).

### Looking at one cutover

`probe.py --log probe.csv` writes one row per packet (sent, received, order,
copies); `probe-effects.py` turns it into loss, RTT, reordering and
duplicates around T0, and a plot:

```
# gnb
sudo /local/repository/scripts/probe.py --pps 5000 --duration 20 --log probe.csv
# (takeover in the middle) then, with T0 from the target site's /var/log/u17-roles.log:
/local/repository/scripts/probe-effects.py probe.csv --roles u17-roles.log --plot cutover.png
```

The RTT panel shows the transition: with both sites holding the session, the
uplink can already use the new site while the downlink still comes from the
old one, which appears as an intermediate RTT level until both have switched.
For TCP, use `ue-tun.py` + iperf3 and `tcp-stall.py` (Test 4).

The same for charging, by hand (on core, at least 2 s after the probe ended,
with probe.csv copied from the gNB):

```
/local/repository/scripts/charging-check.py --probe probe.csv --proxy http://localhost:8081 --session 0 --t0 <T0>
curl -s localhost:8081/v1/n4 | jq .                     # N4 latency per message type and phase
sudo /local/repository/scripts/power-sample.py --out power.csv   # on a site, Ctrl-C to stop
```

## Test 4: moving the NAT state with the unit

Needs the profile parameter `nat`. Set the same mode on both sites with
`nat-mode.sh` (it flushes that site's NAT state):

| Mode | What it does | Expected for an ongoing TCP flow across a migration |
|---|---|---|
| `off` | no translation | survives (nothing to move) |
| `independent` | SNAT to 198.51.100.17–30 with random ports, no sync | **breaks**: the new site picks a new port, the server answers with RST |
| `sync` (default) | the same SNAT + conntrackd over the sync link; `set-role.sh takeover` commits the synced state into the kernel first | survives |
| `deterministic` | NETMAP 10.100.17.x → 198.51.100.(16+x), ports kept, no sync | survives (both sites compute the same mapping; TCP is picked up mid-stream) |

A TCP flow needs a UE with a real IP stack: `ue-tun.py` on the gNB puts one
session's UE address into a network namespace `ue` and tunnels it as GTP-U.
It uses the gNB's GTP-U port, so stop `probe.py` while it runs.

```
# both sites
sudo /local/repository/scripts/nat-mode.sh sync      # or independent / deterministic
sudo /local/repository/scripts/nat-mode.sh status

# gnb: UE for session 1, then a 60 s TCP flow to the DN, sampled every 100 ms
sudo /local/repository/scripts/ue-tun.py --session 1 &
sudo ip netns exec ue iperf3 -c 10.60.0.2 -t 60 -b 20M -i 0.1 -J >flow-sync.json

# meanwhile, a migration (Test 2): core prepare + wait, central-site takeover, core commit
# then, on gnb:
/local/repository/scripts/tcp-stall.py flow-sync.json
```

`tcp-stall.py` says whether the flow completed, its longest stall and the
retransmissions. On the dn-host, `sudo tcpdump -ni any port 5201` shows the
public source address and port before and after the move (same in `sync` and
`deterministic`, different in `independent`).

During `sync`, `nat-mode.sh status` shows the internal cache (this site's
flows) and the external cache (the other site's flows, ready to commit).
Each commit is logged with timestamps and the number of entries in
`/var/log/u17-nat.log`; compare commit time against the number of flows, and
`independent` (flows break) against `sync` (copy the state) and
`deterministic` (compute it).

Notes:
- conntrackd syncs asynchronously: a flow opened in the last moment before
  the takeover may miss the first commit. `set-role.sh` commits again one
  second later; such a flow gets picked up mid-stream in between, with a new
  port in `sync` mode.
- The sync link stands in for an operator's management or DC interconnect
  network; any IP path between the two `u17nat` namespaces would do.

## Viewing the GUIs

From your machine, tunnel through `core`, which can reach both UPFs' N4
addresses over VRF N4:

```
ssh -N -L 8000:192.168.14.2:8000 -L 8001:192.168.24.2:8000 \
       -L 8090:192.168.14.2:8080 -L 8091:192.168.24.2:8080 \
       -L 8081:localhost:8081  <user>@core.<experiment host suffix>
```

| URL | What |
|---|---|
| http://localhost:8000 | BESS GUI, edge-site |
| http://localhost:8001 | BESS GUI, central-site |
| http://localhost:8090/metrics | edge-site pfcpiface metrics |
| http://localhost:8091/metrics | central-site pfcpiface metrics |
| http://localhost:8081/v1/sessions | proxy journal |

## Notes and known limits

- **Not yet run on CloudLab as a whole.** The router configs follow the earlier
  relocation-lab, and the UPF and proxy parts come from relocation-mini, which
  does run. New and untested together: FRR running inside the UPF namespace,
  VRF N4, and the core node. Expect a first round of debugging there.
- **MTU.** Core links carry MPLS labels on 1500-byte VLANs. Small packets (the
  probe, PFCP, BGP) are fine. Full-size packets may need a larger MTU on the
  core links.
- **DPDK mode later.** The sites run BESS in af_packet mode on any NIC.
  For DPDK mode, the site links can't be multiplexed: DPDK takes over the
  whole physical port, so each site link needs its own port on a
  DPDK-capable NIC. That will need a per-link multiplexing option and a
  `upfMode` parameter, which this profile doesn't have yet.
- **Restarting a site:** use `run-upf.sh restart`. **Never** `docker rm pause`:
  the VLAN links are deleted together with the namespace.
- **Restarting the proxy** clears its journal. Afterwards, restart pfcpsim and
  run `sessions.sh reset`, and restart the active site's UPF to remove stale
  sessions.
- **Reusing a pfcpsim baseID** creates duplicate TEIDs and UE IPs. Use a new
  baseID, or delete the sessions first. The pool is a /28, so at most 14
  sessions.

## Files

```
profile.py                CloudLab profile (10 nodes, 13 links + the NAT sync link)
scripts/common.sh         address plan, install helpers
scripts/setup-router.sh   IS-IS/SR-MPLS, VPNv4, VRFs N3/N4/N6, role → LOCAL_PREF
scripts/setup-site.sh     BESS-UPF build + U17 FRR config (role at boot)
scripts/run-upf.sh        start|stop|restart|status of U17 (namespace, FRR, BESS)
scripts/set-role.sh       takeover|primary|backup on a site (the cutover)
scripts/show-u17.sh       which site the transport prefers (on a PE)
scripts/setup-core.sh     pfcp-proxy (systemd) + pfcpsim
scripts/sessions.sh       pfcpsim wrapper: create|modify|delete|show|reset
scripts/migrate.sh        proxy migration: prepare|wait|commit|abort|status
scripts/measure-cutover.sh  repeated cutover measurement (captures on all nodes)
scripts/nat-mode.sh       NAT on a site: off|independent|sync|deterministic|status|commit
scripts/ue-tun.py         a UE with a real IP stack on the gNB (TUN + GTP-U), for TCP tests
scripts/tcp-stall.py      did an iperf3 flow survive, longest stall, retransmissions
scripts/analyze-cutover.py  timeline per run, CSV, summary; scripts/ts-lines.py: timestamps lines
scripts/probe-effects.py  loss, RTT step, reordering, duplicates around a cutover (probe.py --log)
scripts/charging-check.py usage told to the SMF vs. traffic sent, around a migration
scripts/tcp-effects.py    TCP stall, goodput dip/recovery, retransmissions, dup ACKs, RTT around a switch
scripts/power-sample.py   CPU and RAPL energy every 100 ms on a node
patches/pfcpsim-urr.patch links pfcpsim's periodic URR to its PDRs (applied by setup-core.sh)
scripts/setup-gnb.sh      gNB endpoint;  scripts/probe.py: GTP-U probe
scripts/setup-dn.sh       DN host;       scripts/dn_echo.py: UDP echo
pfcp-proxy/               proxy source (milestone 2: migration)
```
