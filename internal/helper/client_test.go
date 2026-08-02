package helper

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"proton_vpn_tui/internal/vpn"
)

func TestClientStatus(t *testing.T) {
	server, client := net.Pipe()
	go func() { _ = ServeConn(server, &fakeEngine{}, 1, 1) }()
	h := NewClient(client)
	st, err := h.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.State != vpn.StateConnected {
		t.Fatalf("state = %v", st.State)
	}
	_ = h.Close()
}

func TestClientStatusHonorsContextCancellation(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	h := NewClient(client)
	defer h.Abort()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := h.Status(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Status error = %v, want context deadline exceeded", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("Status took %s after context cancellation", elapsed)
	}
}
