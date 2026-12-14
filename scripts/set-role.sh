#!/usr/bin/env bash
# set-role.sh <takeover|primary|backup>: change this site's role for U17.
#
# Rewrites the role community on both announcements (N3: 10.30.17.1/32,
# N6: the UE pool) and pushes one BGP update, without resetting the sessions.
# The DC-PEs map the community to LOCAL_PREF, so the transport follows the
# site with the highest role. The cutover is "set-role.sh takeover" on the
# target site; then tidy up with backup on the old site and primary on the new.
# Every change is logged with a nanosecond timestamp in /var/log/u17-roles.log,
# and written to /etc/frr/u17/frr.conf so it survives restarts.
# With NAT in sync mode, takeover first commits the synced NAT state
# (nat-mode.sh commit, logged in /var/log/u17-nat.log).
source /local/repository/scripts/common.sh
source /local/upf-run/env

case ${1:-} in
takeover) RV=$ROLE_TAKEOVER ;; primary) RV=$ROLE_PRIMARY ;; backup) RV=$ROLE_BACKUP ;;
*) echo "usage: $0 <takeover|primary|backup>" >&2; exit 1 ;;
esac

[ -f /etc/frr/u17/vtysh.conf ] || echo "service integrated-vtysh-config" >/etc/frr/u17/vtysh.conf

# NAT state sync: put the other site's NAT state into this kernel before the
# routes move here, and once more a second later for flows opened meanwhile.
if [ "$1" = takeover ] && [ "${NAT:-0}" = 1 ] && [ "$(cat /local/upf-run/nat-mode 2>/dev/null)" = sync ]; then
	bash "$REPO/scripts/nat-mode.sh" commit
	(sleep 1; bash "$REPO/scripts/nat-mode.sh" commit) </dev/null >/dev/null 2>&1 &
fi

T0=$(date +%s.%N)
vtysh -N u17 \
	-c "configure terminal" \
	-c "route-map TO-PE-N3 permit 10" -c "set large-community 65000:1:$RV $UNIT_TAG" -c "exit" \
	-c "route-map TO-PE-N6 permit 10" -c "set large-community 65000:1:$RV $UNIT_TAG" -c "end" \
	-c "clear bgp ipv4 unicast * soft out"
T1=$(date +%s.%N)
# Keep the role across FRR restarts and reboots: the running config changed
# above, the config file FRR starts from changes here.
sed -i "s/^ set large-community 65000:1:[0-9]* / set large-community 65000:1:$RV /" /etc/frr/u17/frr.conf
echo "$1" >/local/upf-run/role
echo "$T0 $T1 $SITE $1 65000:1:$RV" >>/var/log/u17-roles.log
log "$SITE is now $1 (65000:1:$RV)"
