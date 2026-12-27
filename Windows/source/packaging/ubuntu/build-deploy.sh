#!/usr/bin/env bash
# IRVIO Project — SPDX-License-Identifier: AGPL-3.0-only
# Usage: build-deploy.sh OUTPUT EXISTING_EXTRACTED_IRVIO_BUNDLE
set -euo pipefail
out=$(realpath -m "$1")
base=$(realpath "$2")
cd "$(dirname "$0")/../.."
(cd "$base" && sha256sum -c --quiet SHA256SUMS)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work"/{payload/bin,payload/geo,integration/systemd,scripts} "$out"
cp -a "$base/licenses" "$work/"
find "$work/licenses" -type d -exec chmod u+w {} +
cp packaging/ubuntu/{install.sh,uninstall.sh,private-install.sh} "$work/"
cp packaging/ubuntu/manage.sh "$work/"
cp packaging/ubuntu/scripts/* "$work/scripts/"
cp packaging/systemd/*.service packaging/systemd/*.socket "$work/integration/systemd/"
cp packaging/ubuntu/integration/systemd/irvio-server.service "$work/integration/systemd/"
cp "$base/payload/geo/country.mmdb" "$work/payload/geo/"
cp packaging/ubuntu/DB-IP-ATTRIBUTION.md "$work/payload/geo/ATTRIBUTION.md"
printf '{"role":"deploy","bse_build":true}\n' > "$work/BUILD_INFO.json"
for name in irvio irviod irvio-members; do GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -tags irvio_bse2 -trimpath -o "$work/payload/bin/$name" "./cmd/$name"; done
(cd "$work" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
tar -czf "$out/irvio-deploy.tar.gz" -C "$work" .
hash=$(sha256sum "$out/irvio-deploy.tar.gz" | cut -d' ' -f1)
for os in linux windows; do suffix=''; if [[ $os == windows ]]; then suffix=.exe; fi
 GOOS=$os GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-X main.payloadSHA=$hash" -o "$out/irvio-deploy$suffix" ./cmd/irvio-deploy
done
