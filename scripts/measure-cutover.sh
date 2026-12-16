#!/usr/bin/env bash
# measure-cutover.sh: measure how long the transport takes to move U17 between sites.
#
# Run on the core node as your own user (not with sudo). It drives the other
# nodes over SSH on CloudLab's control network, so ssh from core to every node
# must work without a password (see "SSH" below).
#
#   measure-cutover.sh [--mode dual|none] [--runs N] [--pps N] [--to edge|central]
#                      [--settle S] [--after S] [--out DIR]
#
#   --mode dual   (default) a full migration per run: the proxy replays U17 to the
#                 target and dual-writes, set-role.sh takeover moves the transport,
#                 then commit and tidy the roles. Runs alternate direction.
#                 Expect zero probe loss: this is the system under test.
#   --mode none   transport only: takeover without copying any state, then back.
#                 Probe loss = the window in which traffic already reaches a UPF
#                 that has no sessions. This is the "no dual-write" baseline.
#   --runs N      repetitions (default 1; use ~30 for the paper)
#   --pps N       probe rate (default 5000); the switch is resolved to 1/pps
#   --to SITE     first target (default: the site that is not active now)
#   --settle S    seconds of probe traffic before the takeover (default 5; the
#                 charging check calibrates on usage reports before T0)
#   --after S     seconds recorded after the takeover (default 8)
#   --out DIR     results (default ~/cutover-results); one directory per run
#                 and one row per run in DIR/cutover.csv
#   --no-n4-load  don't send Modifications during the run (dual mode sends
#                 them for all sessions every 0.5 s, for N4 latency per phase)
#   --n4-base N   pfcpsim baseID the sessions were created with (default 2)
#   --traffic T   probe (default): probe.py, UDP at --pps, per-packet loss/RTT;
#                 tcp: a real TCP flow (ue-tun.py + iperf3 to the DN) through the
#                 switch, captured at the UE: stall, goodput dip and recovery,
#                 retransmissions, duplicate ACKs, RTT (tcp-effects.py)
#   --tcp-rate R  iperf3 rate (default 20M; keep below what ue-tun.py can carry)
#   --tcp-session N   which session the TCP UE uses (default 1)
#   --tcp-reverse     downlink TCP (the DN sends, iperf3 -R)
#
# Per run, it records on each node:
#   agg-pe   BGP (tcp/179), FIB changes, uplink probe packets on both core-facing links
#   dn-pe    BGP, FIB changes, downlink probe packets on its core link (with labels)
#   core-p   BGP (the route reflector)
#   *-dc-pe  BGP (the target site's eBGP UPDATE arrives here)
#   *-site   /var/log/u17-roles.log (T0 = start of set-role.sh)
#   gnb      probe.py output and per-packet log (loss, RTT, reordering: probe-effects.py),
#            or with --traffic tcp: iperf3 JSON and a capture of the UE's TCP (ue.pcap)
#   *-site   CPU and RAPL energy every 100 ms (power-sample.py)
#   core     the proxy's usage ledger for the probe's session, N4 latency records
#            and migration phase times (charging check, N4 latency per phase)
#   all      clock offset (chronyc tracking, or ntpq -c rv)
# and then runs analyze-cutover.py on the run directory.
#
# Summary over all runs:  analyze-cutover.py summary ~/cutover-results/cutover.csv
#
# SSH: on most CloudLab clusters your home directory is shared between the
# nodes, so this is enough, once, on core:
#   ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519 && cat ~/.ssh/id_ed25519.pub >>~/.ssh/authorized_keys
# Otherwise log in to core with agent forwarding (ssh -A) from your machine.
set -euo pipefail
SCRIPTS=/local/repository/scripts
source "$SCRIPTS/common.sh"

MODE=dual RUNS=1 PPS=5000 TO=auto SETTLE=5 AFTER=8 OUT=$HOME/cutover-results N4_LOAD=1 N4_BASE=2
TRAFFIC=probe TCP_RATE=20M TCP_SESSION=1 TCP_REVERSE=""
while [ $# -gt 0 ]; do
	case $1 in
	--mode) MODE=$2; shift 2 ;;
	--runs) RUNS=$2; shift 2 ;;
	--pps) PPS=$2; shift 2 ;;
	--to) TO=$2; shift 2 ;;
	--settle) SETTLE=$2; shift 2 ;;
	--after) AFTER=$2; shift 2 ;;
	--out) OUT=$2; shift 2 ;;
	--no-n4-load) N4_LOAD=0; shift ;;
	--n4-base) N4_BASE=$2; shift 2 ;;
	--traffic) TRAFFIC=$2; shift 2 ;;
	--tcp-rate) TCP_RATE=$2; shift 2 ;;
	--tcp-session) TCP_SESSION=$2; shift 2 ;;
	--tcp-reverse) TCP_REVERSE=-R; shift ;;
	-h | --help) sed -n '2,56p' "$0"; exit 0 ;;
	*) echo "unknown option $1 (see --help)" >&2; exit 1 ;;
	esac
done
case $MODE in dual | none) ;; *) echo "--mode must be dual or none" >&2; exit 1 ;; esac
case $TRAFFIC in probe | tcp) ;; *) echo "--traffic must be probe or tcp" >&2; exit 1 ;; esac
[ "$(id -u)" -ne 0 ] || { echo "run as your own user, not root (it uses your SSH keys)" >&2; exit 1; }
mkdir -p "$OUT"

ROUTERS="core-p agg-pe edge-dc-pe central-dc-pe dn-pe"
NODES="$ROUTERS edge-site central-site gnb dn-host"
SSH_OPTS=(-n -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
	-o LogLevel=ERROR -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3)
api() { curl -s -m 5 "localhost:8081$1"; }

# Control-network address of each node, from the CloudLab manifest.
declare -A HOST
while read -r n h; do HOST[$n]=$h; done < <(
	python3 - $NODES <<'EOF'
import sys
sys.path.insert(0, "/local/repository/scripts")
from probe import find_node
for n in sys.argv[1:]:
    print(n, find_node(n))
EOF
)

r() { local n=$1; shift; ssh "${SSH_OPTS[@]}" "${HOST[$n]}" "$@"; }

rank() { case $1 in takeover) echo 3 ;; primary) echo 2 ;; backup) echo 1 ;; *) echo 0 ;; esac; }
role_of() { r "$1-site" cat /local/upf-run/role 2>/dev/null || echo unknown; }

active_site() {
	local e c
	e=$(role_of edge) c=$(role_of central)
	if [ "$(rank "$e")" -gt "$(rank "$c")" ]; then echo edge; else echo central; fi
}

other() { [ "$1" = edge ] && echo central || echo edge; }

preflight() {
	log "checking SSH to all nodes"
	local n bad=0
	for n in $NODES; do
		if ! r "$n" true; then echo "  cannot ssh to $n (${HOST[$n]})" >&2; bad=1; fi
	done
	[ $bad -eq 0 ] || { echo "fix SSH first (see the comment at the top of this script)" >&2; exit 1; }
	for n in $NODES; do
		r "$n" "command -v chronyc >/dev/null || command -v ntpq >/dev/null" ||
			log "  note: neither chronyc nor ntpq on $n; its clock offset will be missing"
	done
	local phase
	phase=$(api /v1/migrate | jq -r '.phase // "idle"')
	case $phase in replaying | dual-write | draining)
		echo "a migration is in progress (phase $phase); finish or abort it first" >&2; exit 1 ;;
	esac
	[ "$(api /v1/sessions | jq 'length')" -gt 0 ] ||
		{ echo "the proxy has no sessions; run sessions.sh create 1 first" >&2; exit 1; }
	# The site roles (which site the transport prefers) and the proxy (which UPF
	# the SMF's sessions live on) must agree, or the migration starts from the
	# wrong side.
	local site upf
	site=$(active_site)
	upf=$(api /v1/upfs | jq -r '.[] | select(.active) | .name')
	log "transport prefers $site-site; the proxy's active UPF is ${upf:-none}"
	if [ "$upf" != "$site-site" ]; then
		echo "the roles and the proxy disagree: the transport sends U17 to $site-site, but the proxy's" >&2
		echo "sessions are active on ${upf:-no UPF}. Either migrate the proxy to $site-site" >&2
		echo "(migrate.sh prepare $site-site; migrate.sh wait; migrate.sh commit), or set the roles" >&2
		echo "back: set-role.sh primary on ${upf%-site}-site, set-role.sh backup on the other." >&2
		exit 1
	fi
}

# UL TEID and UE IP of session 0, for probe.py on the gNB.
probe_target() { # probe_target [session index]: UL TEID and UE IP
	api /v1/sessions | jq -r --argjson i "${1:-0}" '
		.[$i].rules.pdrs as $p
		| [($p[] | select(.source == "access") | .teid), (first($p[] | .ue_ip // empty))]
		| @tsv'
}

# Start a recorder on a node; it stops by itself after $DUR seconds.
start_recorders() {
	local d=$1 n
	for n in $ROUTERS; do
		r "$n" "mkdir -p $d && (chronyc tracking || ntpq -c rv) >$d/clock.txt 2>&1 || true;
			nohup sudo timeout $DUR tcpdump -i any -nn -s 200 -Z root -w $d/bgp.pcap 'tcp port 179' </dev/null >$d/tcpdump-bgp.log 2>&1 &"
	done
	for n in agg-pe dn-pe; do
		r "$n" "nohup sudo bash -c 'timeout $DUR ip monitor route | python3 -u $SCRIPTS/ts-lines.py >$d/fib.log' </dev/null >/dev/null 2>&1 &"
	done
	# Probe packets leaving agg-pe (uplink) on each core-facing link, and dn-pe (downlink).
	for spec in "agg-pe agg-edge 10.0.23.1" "agg-pe agg-core 10.0.12.0" "dn-pe dn-core 10.0.15.0"; do
		set -- $spec
		r "$1" "IF=\$(ip -o -4 addr show | awk '\$4 ~ \"^$3/\" {sub(\"@.*\", \"\", \$2); print \$2; exit}');
			nohup sudo timeout $DUR tcpdump -i \"\$IF\" -Q out -nn -s 160 -Z root -w $d/data-$2.pcap mpls </dev/null >$d/tcpdump-$2.log 2>&1 &"
	done
	for n in edge-site central-site gnb; do
		r "$n" "mkdir -p $d && ((chronyc tracking || ntpq -c rv) >$d/clock.txt 2>&1 || true)"
	done
}

collect() {
	local d=$1 dest=$2 n
	for n in $NODES; do
		mkdir -p "$dest/$n"
		case $n in *-site) r "$n" "sudo cp /var/log/u17-roles.log $d/ 2>/dev/null || true" ;; esac
		r "$n" "sudo chmod -R a+rX $d 2>/dev/null; tar -C $d -cf - . 2>/dev/null" | tar -C "$dest/$n" -xf - || true
		r "$n" "sudo rm -rf $d" || true
	done
}

wait_phase() { # wait_phase <phase...>: until the proxy's migration reaches one of them
	local ph i
	for i in $(seq 600); do
		ph=$(api /v1/migrate | jq -r '.phase // "idle"')
		for want in "$@"; do [ "$ph" = "$want" ] && return 0; done
		case $ph in failed | aborted) echo "migration $ph" >&2; api /v1/migrate | jq . >&2; return 1 ;; esac
		sleep 0.2
	done
	echo "timed out waiting for phase $*" >&2
	return 1
}

one_run() {
	local i=$1 frm=$2 to=$3 run d dest teid ue nsess load=""
	run=$(date +%Y%m%d-%H%M%S)-$i
	d=/tmp/cutover-$run
	dest=$OUT/$run
	mkdir -p "$dest/core"
	nsess=$(api /v1/sessions | jq length)
	if [ "$TRAFFIC" = tcp ]; then
		[ "$TCP_SESSION" -lt "$nsess" ] || { echo "--tcp-session $TCP_SESSION: the proxy has $nsess sessions" >&2; exit 1; }
		read -r teid ue < <(probe_target "$TCP_SESSION")
		log "run $i: $frm -> $to ($MODE), TCP ${TCP_REVERSE:+downlink }at $TCP_RATE, UE $ue (session $TCP_SESSION), $nsess sessions"
	else
		read -r teid ue < <(probe_target 0)
		log "run $i: $frm -> $to ($MODE), probe TEID $teid UE $ue at $PPS pps, $nsess sessions"
	fi

	local start
	start=$(date +%s.%N)
	cat >"$dest/meta.env" <<EOF
RUN=$run
MODE=$MODE
FROM=$frm
TO=$to
PPS=$PPS
SETTLE=$SETTLE
AFTER=$AFTER
START=$start
TEID=$teid
UE=$ue
SESSIONS=$nsess
TRAFFIC=$TRAFFIC
TCP_RATE=$TCP_RATE
TCP_REVERSE=$TCP_REVERSE
EOF
	log "  starting power samplers on the sites"
	# CPU and energy on both sites for the whole run (stopped at the end).
	for n in edge-site central-site; do
		r "$n" "mkdir -p $d; nohup sudo timeout 900 python3 $SCRIPTS/power-sample.py --out $d/power.csv \
			--interval 0.1 </dev/null >$d/power.log 2>&1 &"
	done
	# Signalling load: Modifications of all sessions every 0.5 s, from before the
	# migration until after the takeover, to measure N4 latency in each phase.
	if [ "$N4_LOAD" = 1 ] && [ "$MODE" = dual ]; then
		(while [ ! -f "$dest/core/.stop-load" ]; do
			sudo "$SCRIPTS/sessions.sh" modify "$nsess" "$N4_BASE" >/dev/null 2>&1 || true
			sleep 0.5
		done) &
		load=$!
		log "  N4 load: Modification of $nsess sessions every 0.5 s"
		sleep 2   # some latency samples before the migration starts
	fi

	if [ "$MODE" = dual ]; then
		log "  prepare: replaying U17 to $to-site"
		local resp
		resp=$("$SCRIPTS/migrate.sh" prepare "$to-site")
		if [ "$(jq -r '.error // empty' <<<"$resp")" != "" ]; then
			echo "the proxy refused the migration: $(jq -r .error <<<"$resp")" >&2
			[ -n "$load" ] && { touch "$dest/core/.stop-load"; wait "$load" 2>/dev/null || true; }
			exit 1
		fi
		wait_phase dual-write
		log "  dual-write reached"
	fi

	if [ "$TRAFFIC" = tcp ]; then
		# A clean iperf3 server (an aborted test leaves it refusing clients), then
		# the UE: its namespace exists once ue-tun.py is up.
		r dn-host "sudo systemctl restart dn-iperf3"
		r gnb "mkdir -p $d; sudo pkill -f ue-tun.py; nohup sudo timeout $((DUR + 30)) python3 $SCRIPTS/ue-tun.py \
			--teid $teid --ue $ue </dev/null >$d/ue-tun.txt 2>&1 &"
		for _ in $(seq 40); do r gnb "ip netns list | grep -qw ue" && break; sleep 0.25; done
		r gnb "ip netns list | grep -qw ue" || { echo "ue-tun.py did not start; see $d/ue-tun.txt on gnb" >&2; exit 1; }
	fi
	log "  recorders and $TRAFFIC traffic ($((SETTLE + AFTER)) s), takeover by $to-site after ${SETTLE} s"
	start_recorders "$d"
	sleep 1
	if [ "$TRAFFIC" = tcp ]; then
		r gnb "nohup sudo timeout $((SETTLE + AFTER + 3)) ip netns exec ue tcpdump -i ue0 -nn -s 96 -Z root \
			-w $d/ue.pcap tcp port 5201 </dev/null >$d/tcpdump-ue.log 2>&1 &"
		sleep 0.5
		r gnb "nohup sudo timeout $((SETTLE + AFTER + 10)) ip netns exec ue iperf3 -c $DN_IP -t $((SETTLE + AFTER)) \
			-b $TCP_RATE -i 0.1 -J $TCP_REVERSE </dev/null >$d/iperf.json 2>$d/iperf.err &"
	else
		r gnb "mkdir -p $d; nohup sudo timeout $((SETTLE + AFTER + 5)) python3 $SCRIPTS/probe.py \
			--teid $teid --ue $ue --pps $PPS --duration $((SETTLE + AFTER)) --log $d/probe.csv </dev/null >$d/probe.txt 2>&1 &"
	fi
	sleep "$SETTLE"
	r "$to-site" "sudo $SCRIPTS/set-role.sh takeover" >/dev/null
	sleep "$AFTER"
	sleep $((DUR - SETTLE - AFTER))   # recorders and traffic finish
	if [ "$TRAFFIC" = tcp ]; then
		sleep 2   # iperf3 writes its JSON after the test
		r gnb "sudo pkill -INT -f ue-tun.py" || true
	fi
	if [ -n "$load" ]; then
		touch "$dest/core/.stop-load"
		wait "$load" 2>/dev/null || true
	fi

	# Leave the system ready for the next run.
	if [ "$MODE" = dual ]; then
		log "  commit and drain"
		"$SCRIPTS/migrate.sh" commit >/dev/null
		wait_phase "done" idle
		r "$frm-site" "sudo $SCRIPTS/set-role.sh backup" >/dev/null
		r "$to-site" "sudo $SCRIPTS/set-role.sh primary" >/dev/null
	else
		r "$to-site" "sudo $SCRIPTS/set-role.sh backup" >/dev/null
	fi
	sleep 3   # two usage-reporting periods: the last reports and carried-over usage arrive

	for n in edge-site central-site; do
		r "$n" "sudo pkill -INT -f 'power-sample.py --out $d/power.csv'" || true
	done
	# The proxy's view: usage ledger of the probe's session, N4 latency, migration phases.
	local sid
	sid=$(api /v1/sessions | jq -r '.[0].proxy_seid')
	api "/v1/usage/log?session=$sid&since=$start" >"$dest/core/usage.json"
	api "/v1/n4/log?since=$start" >"$dest/core/n4.json"
	api /v1/migrate >"$dest/core/migrate.json"
	rm -f "$dest/core/.stop-load"
	sleep 1
	log "  collecting from all nodes"
	collect "$d" "$dest"

	python3 "$SCRIPTS/analyze-cutover.py" run "$dest" --csv "$OUT/cutover.csv" || log "analysis of $dest failed"
}

DUR=$((SETTLE + AFTER + 4))
preflight
frm=$(active_site)
to=${TO/auto/$(other "$frm")}
[ "$to" != "$frm" ] || { echo "$to is already the active site" >&2; exit 1; }
for i in $(seq "$RUNS"); do
	one_run "$i" "$frm" "$to"
	if [ "$MODE" = dual ]; then
		frm=$to to=$(other "$to")   # the next run moves it back
	fi
done
log "done; summary: $SCRIPTS/analyze-cutover.py summary $OUT/cutover.csv"
