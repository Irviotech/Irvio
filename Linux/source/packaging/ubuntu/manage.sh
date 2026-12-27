#!/usr/bin/env bash
# IRVIO Project — SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
[[ $EUID == 0 && ! -L /opt/irvio && $(stat -c %u /opt/irvio) == 0 ]]
[[ $2 =~ ^[0-9a-f]{32}$ && $(cat /opt/irvio/deploy-id) == "$1:$2" ]]
if [[ $3 != delete ]]; then
    [[ $1 == private ]]
    exec /opt/irvio/bin/irvio-members "${@:3}"
fi
for path in /opt/irvio /var/lib/irvio /etc/irvio /run/irvio; do
    [[ ! -L $path ]]
done
if findmnt -rn -o TARGET | grep -E '^(/opt/irvio|/var/lib/irvio|/run/irvio|/etc/irvio)(/|$)' >/dev/null; then exit 1; fi
if [[ $1 == server ]]; then
    [[ $(cat /opt/irvio/INSTALL_MARKER) == irvio-ubuntu-server-v1 ]]
    /opt/irvio/uninstall.sh
    rm -f -- /etc/irvio/server.env
    if [[ -d /etc/irvio ]]; then rmdir --ignore-fail-on-non-empty /etc/irvio; fi
elif [[ $1 == private ]]; then
    [[ $(readlink /usr/local/bin/irviod) == /opt/irvio/bin/irviod ]]
    units=(irvio.socket irviod.service irvio-persistent.service irvio-boot-recover.service)
    for unit in "${units[@]}"; do
        cmp -s "/opt/irvio/deploy-units/$unit" "/etc/systemd/system/$unit"
        [[ ! -d /etc/systemd/system/$unit.d ]]
    done
    /opt/irvio/bin/irvio stop
    systemctl disable --now irvio-persistent.service irvio-boot-recover.service irvio.socket
    systemctl stop irviod.service
    if pgrep -x irviod >/dev/null || ip link show hydra0 >/dev/null 2>&1; then exit 1; fi
    for unit in "${units[@]}"; do rm -- "/etc/systemd/system/$unit"; done
    rm -- /usr/local/bin/irviod
    systemctl daemon-reload
    rm -rf --one-file-system -- /opt/irvio
else exit 1; fi
rm -rf --one-file-system -- /var/lib/irvio /run/irvio
rm -f -- /var/log/irvio-deploy-install.log
