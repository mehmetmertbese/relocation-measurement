#!/usr/bin/env bash
# setup-core.sh: the core node at the central DC (always on).
#
#   pfcpsim (SMF, Docker network smf 172.30.0.2) -> pfcp-proxy 10.40.0.2:8805
#   -> VRF N4 over the transport -> upf at edge-site (192.168.14.2) / central-site (192.168.24.2)
# The proxy's status API listens on :8081 on all interfaces, including the
# control network, so probe.py on the gNB can read the sessions.
source /local/repository/scripts/common.sh
exec > >(tee -a "$LOG_DIR/setup.log") 2>&1

install_base
install_docker

IF=$(iface_by_ip "$N4_CORE")
# Both sites' N4 links are reached through central-dc-pe (VRF N4).
ip route replace 192.168.0.0/16 via "$CORE_LINK_PE" dev "$IF"
log "core: N4 $N4_CORE on $IF"

log "installing Go and building pfcp-proxy"
GO_VERSION=1.24.0
if ! /usr/local/go/bin/go version 2>/dev/null | grep -q "go$GO_VERSION"; then
	curl -fsSL "https://go.dev/dl/go$GO_VERSION.linux-amd64.tar.gz" | tar -C /usr/local -xz
fi
export PATH=/usr/local/go/bin:$PATH GOTOOLCHAIN=local GOPATH=/root/go HOME=/root
(cd "$REPO/pfcp-proxy" && go mod tidy && go build -o /usr/local/bin/pfcp-proxy ./cmd/pfcp-proxy)
echo 'export PATH=$PATH:/usr/local/go/bin' >/etc/profile.d/go.sh

cat >/etc/systemd/system/pfcp-proxy.service <<EOF
[Unit]
Description=PFCP (N4) proxy for U17
After=network-online.target

[Service]
ExecStart=/usr/local/bin/pfcp-proxy -listen $N4_CORE:8805 -node-ip $N4_CORE -http :8081 \\
    -upf edge-site=$N4_EDGE -upf central-site=$N4_CENTRAL -active edge-site
Restart=always

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now pfcp-proxy

# pfcpsim at a fixed commit, with one patch: its periodic URR is linked to the
# session's PDRs, so the UPF measures usage and sends Session Reports (upstream
# pfcpsim creates the URRs but links none, so nothing would be measured).
PFCPSIM_COMMIT=9345e3177569268e4435a248b180117c292ce081
log "building pfcpsim $PFCPSIM_COMMIT + patches/pfcpsim-urr.patch (output in $LOG_DIR/pfcpsim-build.log)"
[ -d /local/pfcpsim ] || git clone https://github.com/omec-project/pfcpsim.git /local/pfcpsim
if ! grep -q AddURRID /local/pfcpsim/pkg/pfcpsim/session/pdr_builder.go; then
	git -C /local/pfcpsim checkout -q "$PFCPSIM_COMMIT"
	git -C /local/pfcpsim apply "$REPO/patches/pfcpsim-urr.patch"
	docker image rm -f pfcpsim:local >/dev/null 2>&1 || true
fi
if ! docker image inspect pfcpsim:local >/dev/null 2>&1; then
	docker build -t pfcpsim:local /local/pfcpsim >"$LOG_DIR/pfcpsim-build.log" 2>&1
fi
docker network inspect smf >/dev/null 2>&1 || docker network create --subnet 172.30.0.0/24 smf >/dev/null
docker rm -f pfcpsim >/dev/null 2>&1 || true
docker run -d --name pfcpsim --network smf --ip 172.30.0.2 --restart unless-stopped \
	pfcpsim:local -p 12345 --interface eth0 >/dev/null
mark_done
