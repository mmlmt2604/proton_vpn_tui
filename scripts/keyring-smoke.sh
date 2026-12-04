#!/usr/bin/env bash
set -euo pipefail

# Runs the real Secret Service test against a throwaway gnome-keyring inside a
# disposable container. The host keyring is never contacted.
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
image="${PVPN_PROTECTION_SMOKE_IMAGE:-pvpn-verification:local}"
arch="$(docker image inspect --format '{{.Architecture}}' "$image")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
(cd "$root" && GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -c -o "$tmp/store.test" ./internal/store)
docker run --rm --pull never --network none --cap-drop ALL \
  --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,nosuid,nodev \
  --env HOME=/tmp/home --env XDG_RUNTIME_DIR=/tmp/runtime \
  --env PVPN_KEYRING_ISOLATED_CONTAINER=1 \
  --mount "type=bind,src=$tmp/store.test,dst=/store.test,readonly" \
  --entrypoint /bin/sh "$image" -eu -c '
    mkdir -m 700 "$HOME" "$XDG_RUNTIME_DIR"
    exec dbus-run-session -- sh -eu -c '\''
      printf "fixture-password\n" | gnome-keyring-daemon --unlock --components=secrets >/dev/null
      /store.test -test.v -test.timeout=60s -test.run "^TestKeyringRealServiceInContainer$"
    '\''
  '
