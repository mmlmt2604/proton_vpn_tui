package helper

import (
	"context"
	"net"
	"testing"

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
