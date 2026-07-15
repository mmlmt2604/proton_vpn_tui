package helper

import (
	"net"
	"testing"

	"proton_vpn_tui/internal/vpn"
)

func TestServer_TeardownOnEOF(t *testing.T) {
	eng := &fakeEngine{}
	server, client := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- ServeConn(server, eng, 100, 100) }()
	_ = client.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !eng.down {
		t.Fatal("expected Down on EOF")
	}
}

func TestServer_DetachSkipsTeardown(t *testing.T) {
	eng := &fakeEngine{}
	server, client := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- ServeConn(server, eng, 100, 100) }()
	if err := WriteJSONLine(client, Request{ID: 1, Op: "detach"}); err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := ReadJSONLine(client, &resp); err != nil {
		t.Fatal(err)
	}
	_ = client.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if eng.down {
		t.Fatal("detach should skip Down")
	}
}

func TestServer_RejectsWrongUID(t *testing.T) {
	if err := CheckUID(1, 2); err == nil {
		t.Fatal("expected rejection")
	}
}

func TestServer_SignalTeardown(t *testing.T) {
	eng := &fakeEngine{}
	HandleSignal(eng)
	if !eng.down {
		t.Fatal("expected Down")
	}
}

type fakeEngine struct{ down bool }

func (f *fakeEngine) Up(vpn.WireGuardConfig) error { return nil }
func (f *fakeEngine) Down() error                  { f.down = true; return nil }
func (f *fakeEngine) Status() (vpn.ConnectionStatus, error) {
	return vpn.ConnectionStatus{State: vpn.StateConnected}, nil
}
func (f *fakeEngine) ReconcileStaleState() error { return nil }
