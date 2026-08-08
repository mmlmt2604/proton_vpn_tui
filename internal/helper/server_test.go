package helper

import (
	"errors"
	"net"
	"testing"

	"proton_vpn_tui/internal/vpn"
)

func TestServer_ReadOnlyEOFDoesNotTearDownTunnel(t *testing.T) {
	eng := &fakeEngine{}
	server, client := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- ServeConn(server, eng, 100, 100) }()
	if err := WriteJSONLine(client, Request{ID: 1, Op: "status"}); err != nil {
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
	if eng.downCalls != 0 {
		t.Fatalf("Down calls = %d, want 0", eng.downCalls)
	}
}

func TestServer_OwnerEOFTearsDownTunnel(t *testing.T) {
	eng := &fakeEngine{}
	server, client := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- ServeConn(server, eng, 100, 100) }()
	if err := WriteJSONLine(client, Request{ID: 1, Op: "up", Config: &vpn.WireGuardConfig{}}); err != nil {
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
	if eng.downCalls != 1 {
		t.Fatalf("Down calls = %d, want 1", eng.downCalls)
	}
}

func TestServer_FailedUpEOFStillRetriesCleanup(t *testing.T) {
	eng := &fakeEngine{upErr: errors.New("partial up")}
	server, client := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- ServeConn(server, eng, 100, 100) }()
	if err := WriteJSONLine(client, Request{ID: 1, Op: "up", Config: &vpn.WireGuardConfig{}}); err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := ReadJSONLine(client, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.OK {
		t.Fatal("failed Up returned OK")
	}
	_ = client.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if eng.downCalls != 1 {
		t.Fatalf("Down calls = %d, want 1", eng.downCalls)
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
	if eng.downCalls != 0 {
		t.Fatal("detach should skip Down")
	}
}

func TestServer_RejectsWrongUID(t *testing.T) {
	if err := CheckUID(1, 2); err == nil {
		t.Fatal("expected rejection")
	}
}

func TestServer_AllowsRootToRecoverUserHelper(t *testing.T) {
	if err := CheckUID(0, 1000); err != nil {
		t.Fatalf("root rejected: %v", err)
	}
}

func TestServer_SignalTeardown(t *testing.T) {
	eng := &fakeEngine{}
	HandleSignal(eng)
	if eng.downCalls != 1 {
		t.Fatal("expected Down")
	}
}

type fakeEngine struct {
	upErr     error
	downErr   error
	downCalls int
}

func (f *fakeEngine) Up(vpn.WireGuardConfig) error { return f.upErr }
func (f *fakeEngine) Down() error {
	f.downCalls++
	return f.downErr
}
func (f *fakeEngine) Status() (vpn.ConnectionStatus, error) {
	return vpn.ConnectionStatus{State: vpn.StateConnected}, nil
}
func (f *fakeEngine) ReconcileStaleState() error { return nil }
