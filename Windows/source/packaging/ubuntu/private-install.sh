#!/usr/bin/env bash
# IRVIO Project — SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
umask 077
BUNDLE=$(cd "$(dirname "$0")" && pwd -P)
source "$BUNDLE/scripts/common.sh"
require_root
check_bundle "$BUNDLE"
check_host
check_fresh_targets
[[ ! -e $STATE && ! -e /etc/irvio && $(systemctl show irvio-server.service -p LoadState --value) == not-found ]]
apt-get update
apt-get install -y --no-install-recommends iproute2 nftables procps ca-certificates
check_quiescent
getent group irvio >/dev/null || groupadd --system irvio
install -d -m 0755 /opt/irvio/bin
install -m 0755 "$BUNDLE"/payload/bin/{irvio,irviod} /opt/irvio/bin/
ln -s /opt/irvio/bin/irviod /usr/local/bin/irviod
install -d -m 0700 /var/lib/irvio
install -d -m 0755 /var/lib/irvio/geo
install -m 0644 "$BUNDLE"/payload/geo/{country.mmdb,ATTRIBUTION.md} /var/lib/irvio/geo/
for unit in "${UNITS[@]}"; do install -m 0644 "$BUNDLE/integration/systemd/$unit" "/etc/systemd/system/$unit"; done
systemctl daemon-reload
systemctl enable irvio-boot-recover.service irvio.socket irvio-persistent.service
systemctl start irvio.socket
mkdir -m 0700 "$BUNDLE/invite"
cd "$BUNDLE/invite"
/opt/irvio/bin/irvio --mode client --bootstrap "$1" --persistent >/dev/null
test -s /var/lib/irvio/profile/persistent-sharing-v1.json
