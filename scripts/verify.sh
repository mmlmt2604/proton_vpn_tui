#!/bin/sh
set -eu

case "${1-}" in
	'') mode=full ;;
	--portable) mode=portable ;;
	*) echo 'Usage: sh scripts/verify.sh [--portable]' >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || { echo 'Too many arguments' >&2; exit 2; }

cd "$(dirname "$0")/.."
host=$(go env GOHOSTOS)
if [ "$mode" = full ] && [ "$host" != linux ]; then
	echo 'Full verification requires Linux. Use make verify-portable for partial checks.' >&2
	exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

echo 'Checking Go formatting'
unformatted=$(gofmt -l cmd internal)
if [ -n "$unformatted" ]; then
	printf '%s\n' "$unformatted" >&2
	exit 1
fi

echo 'Checking module checksums'
go mod verify

if [ "$mode" = full ]; then
	echo 'Running all tests with race detection and coverage'
	go test -race -count=1 -timeout=5m -coverprofile="$work/coverage.out" ./...
	go tool cover -func="$work/coverage.out"
	echo 'Running static checks'
	go vet ./...
	echo 'Building the Linux CLI'
	go build -o "$work/pvpn" ./cmd/pvpn
	echo 'Checking CLI rejection of an unknown command'
	if "$work/pvpn" verify-unknown-command >"$work/unknown.out" 2>&1; then
		echo 'Unknown command unexpectedly succeeded' >&2
		exit 1
	fi
	cat "$work/unknown.out"
else
	echo 'Running internal package tests with race detection'
	go test -race -count=1 -timeout=5m ./internal/...
	go vet ./internal/...
fi

for arch in amd64 arm64; do
	echo "Building CLI and compiling all tests for linux/$arch"
	mkdir "$work/$arch"
	GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -o "$work/$arch/pvpn" ./cmd/pvpn
	GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -c -o "$work/$arch/" ./...
	GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go vet ./...
done

echo 'Compiling the integration-tagged suite without running it'
mkdir "$work/integration"
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -tags=integration -o "$work/integration/" ./...

if [ "$mode" = full ]; then
	echo 'Automated verification passed. Live VPN acceptance remains separate. See docs/verification.md.'
else
	echo 'PARTIAL verification passed. Linux CLI tests and live VPN acceptance have not run.'
fi
