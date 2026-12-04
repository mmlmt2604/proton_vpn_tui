BINARY := pvpn
.DEFAULT_GOAL := build

.PHONY: build test test-integration lint run verify verify-portable verify-vulnerabilities verify-firewall verify-cli verify-tui verify-keyring

verify:
	sh scripts/verify.sh

verify-portable:
	sh scripts/verify.sh --portable

verify-vulnerabilities:
	go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...

verify-firewall:
	bash scripts/protection-smoke.sh

verify-keyring:
	bash scripts/keyring-smoke.sh

verify-cli:
	bash scripts/cli-smoke.sh

verify-tui:
	bash scripts/tui-smoke.sh

build:
	go build -o $(BINARY) ./cmd/pvpn

test:
	go test ./...

test-integration:
	PROTON_VPN_TUI_E2E=1 go test -tags=integration ./...

lint:
	go vet ./...
	@if command -v golangci-lint >/dev/null 2>&1; then golangci-lint run ./...; else echo "golangci-lint not installed; skipped"; fi

run: build
	./$(BINARY)
