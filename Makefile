BINARY := pvpn

.PHONY: build test test-integration lint run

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
