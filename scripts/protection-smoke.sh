#!/usr/bin/env bash
set -euo pipefail

# No host nft commands. NET_ADMIN applies only to Docker's separate namespace.
# Supply an existing image with nft installed. No image is pulled or built here.
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
image="${PVPN_PROTECTION_SMOKE_IMAGE:-pvpn-verification:local}"
if [[ "${1:-}" == "--help" ]]; then
  printf '%s\n' 'Usage: PVPN_PROTECTION_SMOKE_IMAGE=<local-image-with-nft> scripts/protection-smoke.sh' \
    'Runs compiled Go tests in a disposable Docker namespace with NET_ADMIN and --network none.' \
    'This tests nft rules, cleanup ownership, and IPv4/IPv6 UDP capture in isolation; WSL boot and DNS tunneling remain unverified.'
  exit 0
fi
arch="$(docker image inspect --format '{{.Architecture}}' "$image")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
(
  cd "$root"
  GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -c -o "$tmp/protection.test" ./internal/protection
)
docker run --rm --pull never --network none --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SETUID --cap-add SETGID \
  --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,nosuid,nodev \
  --env PVPN_PROTECTION_ISOLATED_CONTAINER=1 \
  --mount "type=bind,src=$tmp/protection.test,dst=/protection.test,readonly" \
  --entrypoint /protection.test "$image" -test.v -test.timeout=60s
