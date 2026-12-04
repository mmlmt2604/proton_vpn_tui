#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
image="${PVPN_PROTECTION_SMOKE_IMAGE:-pvpn-verification:local}"
arch="$(docker image inspect --format '{{.Architecture}}' "$image")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
(cd "$root" && GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -o "$tmp/pvpn" ./cmd/pvpn)
docker run --rm --pull never --network none --cap-drop ALL --cap-add NET_ADMIN \
  --security-opt no-new-privileges --read-only \
  --tmpfs /tmp:rw,nosuid,nodev --tmpfs /run:rw,nosuid,nodev --tmpfs /etc/pvpn:rw,nosuid,nodev \
  --env XDG_CONFIG_HOME=/tmp/config --env PVPN_SECRET_STORE=file \
  --mount "type=bind,src=$tmp/pvpn,dst=/pvpn,readonly" \
  --entrypoint /bin/sh "$image" -eu -c '
    /pvpn storage status
    if PVPN_SECRET_STORE=invalid /pvpn storage status; then
      echo "invalid storage policy succeeded" >&2; exit 1
    fi
    /pvpn protection restore
    /pvpn helper >/tmp/helper.log 2>&1 &
    helper_pid=$!
    trap '\''kill -TERM "$helper_pid" 2>/dev/null || true'\'' EXIT
    timeout 10 sh -c '\''until test -S /run/pvpn/helper.sock; do sleep 0.05; done'\''
    /pvpn protection enable >/tmp/enabled
    grep '\''"requested": true'\'' /tmp/enabled
    /pvpn disconnect
    /pvpn protection status >/tmp/blocked
    grep '\''"state": "blocked"'\'' /tmp/blocked
    grep '\''"enforced": true'\'' /tmp/blocked
    kill -KILL "$helper_pid"
    wait "$helper_pid" 2>/dev/null || true
    /pvpn protection status >/tmp/after-crash
    grep '\''"enforced": true'\'' /tmp/after-crash
    /pvpn protection restore >/tmp/restored
    grep '\''"state": "blocked"'\'' /tmp/restored
    /pvpn protection disable --offline >/tmp/disabled
    grep '\''"state": "disabled"'\'' /tmp/disabled
    /pvpn protection disable --offline >/dev/null
    echo "CLI protection lifecycle, helper crash, restore, and emergency recovery passed"
  '
