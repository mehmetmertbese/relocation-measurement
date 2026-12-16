#!/usr/bin/env bash
# run-upf.sh [start|stop|restart|status]: U17 on this site PC.
#
# As upstream scripts/docker_setup.sh (af_packet): a "pause" container owns
# the namespace, the site links are moved into it, and bess, bess-web,
# bess-pfcp and bess-routectl share it. FRR (pathspace u17) runs in the same
# namespace and supplies the routes that bess-routectl copies into BESS.
#
# "stop" moves the links back to the host before removing the namespace. Do
# that rather than "docker rm pause": with link multiplexing the links are VLAN
# devices, and the kernel deletes them along with their namespace.
#
# With NAT=1 (see setup-site.sh), the N6 link and the sync link live in a
# second namespace, u17nat, where the N6 link is bridged to a veth pair:
#
#   BESS/FRR (pause): n6upf 192.168.S6.2 ==veth== n6nat -[br-n6]- N6 link -> DC-PE
#                                                  u17nat: iptables NAT (br_netfilter),
#                                                  conntrackd on the sync link
#
# The UPF and FRR see the same address and peer as without NAT; the bridge
# translates the UE pool to the public block on the way out (nat-mode.sh).
source /local/repository/scripts/common.sh
source /local/upf-run/env

RUN=/local/upf-run
VERSION=$(cat /local/upf/VERSION)
BESS_IMG=upf-bess:$VERSION
PFCP_IMG=upf-pfcp:$VERSION
NS=pause
N3_LINK=192.168.${S}3.2
N6_LINK=192.168.${S}6.2
N4_IP=192.168.${S}4.2
N4_GW=192.168.${S}4.1
NAT=${NAT:-0}
UPF_CORE_IF=${UPF_CORE_IF:-$CORE_IF}
SYNC_IF=${SYNC_IF:-}
# Links moved into the UPF namespace; with NAT, N6 is the veth (created later).
if [ "$NAT" = 1 ]; then PHYS_UPF="$ACCESS_IF $N4_IF"; else PHYS_UPF="$ACCESS_IF $CORE_IF $N4_IF"; fi
IFS_ALL="$ACCESS_IF $UPF_CORE_IF $N4_IF"

nsx() { ip netns exec "$NS" "$@"; }
natx() { ip netns exec "$NAT_NS" "$@"; }

# Move the physical links out of u17nat and delete it (VLAN devices would be
# deleted with the namespace otherwise).
nat_teardown() {
	[ -e "/var/run/netns/$NAT_NS" ] || return 0
	natx conntrackd -C "$NAT_CONF" -k >/dev/null 2>&1 || true
	for i in $CORE_IF $SYNC_IF; do natx ip link set "$i" netns 1 2>/dev/null || true; done
	ip netns del "$NAT_NS" 2>/dev/null || true
}

# The NAT namespace: bridge N6 link <-> veth to the UPF namespace, sync link.
nat_setup() {
	[ "$NAT" = 1 ] || return 0
	if natx ip link show br-n6 >/dev/null 2>&1 && natx ip link show "$CORE_IF" >/dev/null 2>&1 &&
		nsx ip link show n6upf >/dev/null 2>&1; then
		return 0
	fi
	nat_teardown
	ip link del n6upf 2>/dev/null || true
	ip netns add "$NAT_NS"
	ip link add n6upf type veth peer name n6nat
	ip link set n6upf netns "$NS"
	ip link set n6nat netns "$NAT_NS"
	for i in $CORE_IF $SYNC_IF; do
		ip addr flush dev "$i"
		ip link set "$i" netns "$NAT_NS"
	done
	natx ip link set lo up
	natx ip link add br-n6 type bridge
	natx ip link set "$CORE_IF" master br-n6
	natx ip link set n6nat master br-n6
	for i in br-n6 "$CORE_IF" n6nat "$SYNC_IF"; do natx ip link set "$i" up; done
	natx ip addr replace "10.77.0.$S/30" dev "$SYNC_IF"
	log "NAT namespace $NAT_NS created (bridge br-n6: $CORE_IF + n6nat, sync $SYNC_IF)"
}

nat_configure() {
	[ "$NAT" = 1 ] || return 0
	# Bridged IPv4 must pass through iptables (br_netfilter) for the NAT rules.
	modprobe br_netfilter 2>/dev/null || true
	natx sysctl -qw net.bridge.bridge-nf-call-iptables=1 2>/dev/null ||
		sysctl -qw net.bridge.bridge-nf-call-iptables=1
	# Downlink: after un-NAT (public block -> UE address), br_netfilter routes
	# the new destination and resolves its neighbour to set the frame's
	# destination MAC. The route must point back into the bridge, and its next
	# hop must be the UPF: the UE addresses themselves never answer ARP. So the
	# UE pool goes via the UPF's N6 address, with the veth's MAC fixed (no ARP).
	# That lookup also checks the source (10.60.0.x) with rp_filter, and this
	# namespace has no route back to it: the bridge must not filter. The
	# namespace copied the host's IPv4 defaults (Ubuntu: loose), and br-n6 was
	# created with them, so set it on br-n6 itself, not only on all/default.
	natx sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 \
		net.ipv4.conf.br-n6.rp_filter=0
	natx ip route replace "$UE_POOL" via "$N6_LINK" dev br-n6 onlink
	natx ip neigh replace "$N6_LINK" lladdr "$(nsx cat /sys/class/net/n6upf/address)" dev br-n6 nud permanent
	# Pick up mid-stream TCP after a move, and don't drop it on window tracking.
	natx sysctl -qw net.netfilter.nf_conntrack_tcp_loose=1 net.netfilter.nf_conntrack_tcp_be_liberal=1 2>/dev/null || true
	# The UPF reads n6upf with AF_PACKET: no GRO/GSO super-packets on this path.
	for i in "$CORE_IF" n6nat; do natx ethtool -K "$i" gro off gso off tso off lro off >/dev/null 2>&1 || true; done
	nsx ethtool -K n6upf gro off gso off tso off lro off >/dev/null 2>&1 || true
}

frr_stop() {
	pkill -f -- "-N u17" 2>/dev/null || true
	sleep 1
}

frr_start() {
	frr_stop
	mkdir -p /var/run/frr/u17 /var/log/frr
	chown -R frr:frr /var/run/frr/u17 /var/log/frr
	nsx /usr/lib/frr/zebra -N u17 -d -A 127.0.0.1 -f /etc/frr/u17/frr.conf
	sleep 1
	nsx /usr/lib/frr/bgpd -N u17 -d -A 127.0.0.1 -f /etc/frr/u17/frr.conf
	log "FRR (u17) started in namespace $NS"
}

stop() {
	frr_stop
	docker rm -f bess-web bess-routectl bess-pfcp bess >/dev/null 2>&1 || true
	if [ -e "/var/run/netns/$NS" ]; then
		for i in $PHYS_UPF; do nsx ip link set "$i" netns 1 2>/dev/null || true; done
	fi
	nat_teardown
	ip link del n6upf 2>/dev/null || true
	docker rm -f "$NS" >/dev/null 2>&1 || true
	rm -f "/var/run/netns/$NS"
	pairs=("$ACCESS_IF $N3_LINK" "$CORE_IF $N6_LINK" "$N4_IF $N4_IP")
	[ "$NAT" = 1 ] && pairs+=("$SYNC_IF 10.77.0.$S")
	for pair in "${pairs[@]}"; do
		set -- $pair
		ip link set "$1" up 2>/dev/null || true
		ip addr replace "$2/30" dev "$1" 2>/dev/null || true
	done
	log "U17 stopped"
}

netns() {
	if ! { docker inspect -f '{{.State.Running}}' "$NS" 2>/dev/null | grep -q true &&
		[ -e "/var/run/netns/$NS" ] && nsx ip link show "$ACCESS_IF" >/dev/null 2>&1; }; then
		docker rm -f "$NS" >/dev/null 2>&1 || true
		rm -f "/var/run/netns/$NS"
		docker run --name "$NS" -td --restart unless-stopped --hostname "$(hostname -s)" \
			registry.k8s.io/pause:3.9 >/dev/null
		mkdir -p /var/run/netns
		ln -sf "$(docker inspect --format='{{.NetworkSettings.SandboxKey}}' "$NS")" "/var/run/netns/$NS"
		for i in $PHYS_UPF; do
			ip addr flush dev "$i"
			ip link set "$i" netns "$NS"
		done
		log "namespace $NS created"
	fi
	nat_setup
	nat_configure
	# Idempotent configuration (also repairs a half-configured namespace).
	for i in $IFS_ALL; do
		nsx ip link set "$i" up
		nsx ip link set "$i" promisc off
		nsx ip link set dev "$i" xdp off 2>/dev/null || true
	done
	nsx ip addr flush dev "$ACCESS_IF"
	nsx ip addr add "$U17_N3/32" dev "$ACCESS_IF"     # first address: pfcpiface's N3 address
	nsx ip addr add "$N3_LINK/30" dev "$ACCESS_IF"    # BGP peering with the DC-PE
	nsx ip addr replace "$N6_LINK/30" dev "$UPF_CORE_IF"
	nsx ip addr replace "$N4_IP/30" dev "$N4_IF"
	# Only BGP-learned routes should reach BESS: drop Docker's default route.
	nsx ip route del default 2>/dev/null || true
	# N4: the proxy (core node) is reached through VRF N4 on the DC-PE.
	nsx ip route replace "$N4_CORE/32" via "$N4_GW" dev "$N4_IF"
	nsx iptables -C OUTPUT -p icmp --icmp-type port-unreachable -j DROP 2>/dev/null ||
		nsx iptables -I OUTPUT -p icmp --icmp-type port-unreachable -j DROP
	log "namespace $NS configured"
}

start() {
	netns
	frr_start
	docker rm -f bess-web bess-routectl bess-pfcp bess >/dev/null 2>&1 || true

	docker run --name bess -td --restart unless-stopped \
		--ulimit memlock=-1 -v /dev/hugepages:/dev/hugepages \
		-v "$RUN/conf":/opt/bess/bessctl/conf \
		--net container:"$NS" --cap-add IPC_LOCK --cap-add NET_ADMIN \
		"$BESS_IMG" -grpc-url=0.0.0.0:10514 >/dev/null
	log "waiting for bessd"
	local ok=""
	for _ in $(seq 90); do
		if docker exec bess ./bessctl show version >/dev/null 2>&1; then ok=1; break; fi
		if ! docker inspect -f '{{.State.Running}}' bess 2>/dev/null | grep -q true; then
			log "bess exited:"; docker logs --tail 30 bess 2>&1 || true; exit 1
		fi
		sleep 2
	done
	[ -n "$ok" ] || { log "bessd not answering:"; docker logs --tail 30 bess 2>&1 || true; exit 1; }
	for attempt in 1 2 3; do
		docker exec bess ./bessctl run up4 && break
		log "bessctl run up4 failed (attempt $attempt)"
		[ "$attempt" = 3 ] && exit 1
		sleep 5
	done

	docker run --name bess-web -d --restart unless-stopped \
		--net container:bess --entrypoint bessctl \
		"$BESS_IMG" http 0.0.0.0 8000 >/dev/null
	docker run --name bess-pfcp -td --restart on-failure \
		--net container:"$NS" -v "$RUN/conf/upf.jsonc":/conf/upf.jsonc \
		"$PFCP_IMG" -config /conf/upf.jsonc >/dev/null
	docker run --name bess-routectl -td --restart unless-stopped \
		-v "$RUN/conf/route_control.py":/route_control.py \
		--net container:"$NS" --pid container:bess --entrypoint /route_control.py \
		"$BESS_IMG" -i "$ACCESS_IF" "$UPF_CORE_IF" >/dev/null
	if [ "$NAT" = 1 ]; then
		bash "$REPO/scripts/nat-mode.sh" "$(cat "$RUN/nat-mode" 2>/dev/null || echo sync)"
	fi
	log "U17 at $SITE running: N3 $U17_N3, N4 $N4_IP, role $(cat "$RUN/role" 2>/dev/null || echo ?), GUI http://$N4_IP:8000"
}

status() {
	docker ps --filter name=bess --filter name="$NS" --format '{{.Names}}\t{{.Status}}'
	echo "--- addresses and routes in $NS"
	nsx ip -br addr 2>/dev/null || echo "(no namespace)"
	nsx ip route 2>/dev/null || true
	if [ "$NAT" = 1 ]; then
		echo "--- NAT ($NAT_NS)"
		bash "$REPO/scripts/nat-mode.sh" status 2>/dev/null || true
	fi
	echo "--- BGP"
	vtysh -N u17 -c "show bgp ipv4 unicast summary" 2>/dev/null || echo "(FRR u17 not running)"
	echo "--- pfcpiface log"
	docker logs --tail 10 bess-pfcp 2>&1 || true
}

case ${1:-start} in
start) start ;;
stop) stop ;;
restart) stop; start ;;
status) status ;;
*) echo "usage: $0 [start|stop|restart|status]" >&2; exit 1 ;;
esac
