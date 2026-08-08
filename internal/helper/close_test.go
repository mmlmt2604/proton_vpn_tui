package helper

import (
	"context"
	"net"
	"testing"

	"proton_vpn_tui/internal/vpn"
)

func TestClientClose_DetachesSoTunnelSurvives(t *testing.T) {
	eng := &fakeEngine{}
	server, client := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- ServeConn(server, eng, 1, 1) }()
	h := NewClient(client)
	if err := h.Up(context.Background(), vpn.WireGuardConfig{PrivateKey: "p"}); err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if eng.downCalls != 0 {
		t.Fatal("routine Close must not tear the tunnel down")
	}
}

func TestClientAbort_ClosesWithoutDetachSoServerRetriesTeardown(t *testing.T) {
	eng := &fakeEngine{}
	server, client := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- ServeConn(server, eng, 1, 1) }()
	h := NewClient(client)
	if err := h.Up(context.Background(), vpn.WireGuardConfig{PrivateKey: "p"}); err != nil {
		t.Fatal(err)
	}
	if err := h.Abort(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if eng.downCalls != 1 {
		t.Fatal("Abort must leave ownership attached so EOF retries Down")
	}
}
