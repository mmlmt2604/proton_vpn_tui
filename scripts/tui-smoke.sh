#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
image="${PVPN_PROTECTION_SMOKE_IMAGE:-pvpn-verification:local}"
arch="$(docker image inspect --format '{{.Architecture}}' "$image")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
(cd "$root" && GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -o "$tmp/pvpn" ./cmd/pvpn)
python3 "$root/scripts/terminal-smoke.py" docker run --rm --pull never -it \
  --network none --cap-drop ALL --cap-add NET_ADMIN \
  --security-opt no-new-privileges --read-only \
  --tmpfs /tmp:rw,nosuid,nodev --tmpfs /run:rw,nosuid,nodev --tmpfs /etc/pvpn:rw,nosuid,nodev \
  --env XDG_CONFIG_HOME=/tmp/config --env PVPN_SECRET_STORE=file \
  --env TERM=xterm-256color \
  --mount "type=bind,src=$tmp/pvpn,dst=/pvpn,readonly" \
  --entrypoint /pvpn "$image" tui
