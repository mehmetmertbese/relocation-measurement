#!/usr/bin/env bash
# nat-mode.sh <off|independent|sync|deterministic> | status | commit
#
# NAT for unit U17 on this site (needs the profile parameter "nat"). The UE
# pool 10.100.17.0/28 is translated to U17's public block 198.51.100.16/28
# where N6 leaves the site (bridge br-n6 in namespace u17nat). The block is
# announced with the unit, so the takeover moves it with the UE pool and the
# N3 address. Set the same mode on both sites.
#
#   off            no translation (the UE pool is routed as is)
#   independent    SNAT with random ports, no state sync: the baseline. After a
#                  move, the new site picks new ports, so ongoing flows break.
#   sync           the same SNAT, plus conntrackd syncing NAT state between the
#                  sites over the sync link. set-role.sh takeover commits the
#                  synced state into the kernel before moving the routes.
#   deterministic  1:1 mapping (NETMAP 10.100.17.x -> 198.51.100.(16+x)), ports
#                  kept: both sites compute the same mapping, nothing is synced.
#                  Ongoing TCP is picked up mid-stream (nf_conntrack_tcp_loose).
#
#   status         mode, rules, conntrack entries, conntrackd caches
#   commit         push conntrackd's external cache into the kernel (sync mode;
#                  set-role.sh takeover does this for you)
#
# Changing the mode flushes this site's NAT state.
source /local/repository/scripts/common.sh
source /local/upf-run/env
RUN=/local/upf-run

[ "${NAT:-0}" = 1 ] || { echo "NAT is not enabled on this site (profile parameter \"nat\")" >&2; exit 1; }
[ -e "/var/run/netns/$NAT_NS" ] || { echo "namespace $NAT_NS missing: run run-upf.sh start" >&2; exit 1; }

natx() { ip netns exec "$NAT_NS" "$@"; }
ctd() { natx conntrackd -C "$NAT_CONF" "$@"; }
ctd_running() { ctd -s >/dev/null 2>&1; }

ctd_start() {
	ctd_running && return 0
	rm -f /var/lock/conntrackd-u17.lock /var/run/conntrackd-u17.ctl
	ctd -d
	for _ in $(seq 20); do ctd_running && break; sleep 0.25; done
	ctd_running || { echo "conntrackd did not start; see /var/log/conntrackd-u17.log" >&2; exit 1; }
	ctd -n 2>/dev/null || true   # ask the other site for its state
}

ctd_stop() { ctd_running && ctd -k >/dev/null 2>&1 || true; }

rules() {
	natx iptables -t nat -N U17NAT 2>/dev/null || true
	natx iptables -t nat -F U17NAT
	natx iptables -t nat -C POSTROUTING -j U17NAT 2>/dev/null || natx iptables -t nat -A POSTROUTING -j U17NAT
	# Only packets from the UE pool leaving through the bridge toward the DC-PE.
	case $1 in
	independent | sync)
		natx iptables -t nat -A U17NAT -s "$UE_POOL" -o br-n6 \
			-j SNAT --to-source "$NAT_FIRST-$NAT_LAST" --random-fully ;;
	deterministic)
		natx iptables -t nat -A U17NAT -s "$UE_POOL" -o br-n6 -j NETMAP --to "$NAT_POOL" ;;
	esac
}

status() {
	echo "mode: $(cat "$RUN/nat-mode" 2>/dev/null || echo unset)"
	natx iptables -t nat -S U17NAT 2>/dev/null | sed 's/^/  /'
	echo "conntrack entries from the UE pool: $(natx conntrack -L -s "$UE_POOL" 2>/dev/null | wc -l)"
	if ctd_running; then
		echo "conntrackd: running; internal cache $(ctd -i 2>/dev/null | wc -l), external cache $(ctd -e 2>/dev/null | wc -l) entries"
	else
		echo "conntrackd: not running"
	fi
}

case ${1:-status} in
off | independent | sync | deterministic)
	if [ "$1" = sync ]; then ctd_start; else ctd_stop; fi
	rules "$1"
	# (conntrack is loaded by now) pick up mid-stream TCP after a move
	natx sysctl -qw net.netfilter.nf_conntrack_tcp_loose=1 net.netfilter.nf_conntrack_tcp_be_liberal=1 || true
	natx conntrack -F >/dev/null 2>&1 || true
	echo "$1" >"$RUN/nat-mode"
	log "NAT mode on $SITE: $1"
	;;
commit)
	ctd_running || { echo "conntrackd is not running (mode sync?)" >&2; exit 1; }
	n=$(ctd -e 2>/dev/null | wc -l)
	t0=$(date +%s.%N)
	ctd -c
	t1=$(date +%s.%N)
	echo "$t0 $t1 $SITE commit $n" >>/var/log/u17-nat.log
	log "committed $n synced entries into the kernel in $(awk -v a="$t0" -v b="$t1" 'BEGIN {printf "%.1f", (b - a) * 1000}') ms"
	;;
status) status ;;
*) echo "usage: $0 <off|independent|sync|deterministic|status|commit>" >&2; exit 1 ;;
esac
