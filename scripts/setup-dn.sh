#!/usr/bin/env bash
# setup-dn.sh: the data network host behind dn-pe (VRF N6), with a UDP echo
# on 10.60.0.2:9000 for probe.py and an iperf3 server on 10.60.0.2:5201 for
# TCP tests (ue-tun.py on the gNB). The UE pool, and U17's public NAT block,
# are reached through the transport.
source /local/repository/scripts/common.sh
exec > >(tee -a "$LOG_DIR/setup.log") 2>&1

install_base
apt-get install -y -q iperf3
IF=$(iface_by_ip "$DN_IP")
ip route replace "$UE_POOL" via "$DN_LINK_PE" dev "$IF"
ip route replace "$NAT_POOL" via "$DN_LINK_PE" dev "$IF"
sysctl -qw net.ipv4.conf.all.rp_filter=0 "net.ipv4.conf.$IF.rp_filter=0"

cat >/etc/systemd/system/dn-echo.service <<EOF
[Unit]
Description=UDP echo on the DN address (for probe.py)
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 $REPO/scripts/dn_echo.py --bind $DN_IP --port 9000
Restart=always

[Install]
WantedBy=multi-user.target
EOF
cat >/etc/systemd/system/dn-iperf3.service <<EOF
[Unit]
Description=iperf3 server on the DN address (TCP tests from ue-tun.py)
After=network-online.target

[Service]
ExecStart=/usr/bin/iperf3 -s -B $DN_IP
Restart=always

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now dn-echo dn-iperf3
log "DN: $DN_IP on $IF, echo on :9000, iperf3 on :5201, UE pool and $NAT_POOL via dn-pe"
mark_done
