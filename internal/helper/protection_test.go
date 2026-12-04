package helper

import (
	"context"
	"errors"
	"net"
	"testing"

	"proton_vpn_tui/internal/protection"
	"proton_vpn_tui/internal/vpn"
)

type protectionEngine struct {
	fakeEngine
	enabled bool
	changes int
}

func (e *protectionEngine) SetProtection(_ context.Context, enabled bool) error {
	e.enabled = enabled
	e.changes++
	return nil
}
func (e *protectionEngine) ProtectionStatus(context.Context) (protection.Status, error) {
	return protection.Status{Requested: e.enabled}, nil
}

func TestProtectionControlUsesAuthenticatedHelperAndSurvivesClientExit(t *testing.T) {
	eng := &protectionEngine{}
	server, client := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- ServeConn(server, eng, 100, 100) }()
	h := NewClient(client)
	for _, action := range []string{"enable", "status", "disable", "enable"} {
		status, err := h.Protection(context.Background(), action)
		if err != nil {
			t.Fatal(err)
		}
		if status.Requested != (action != "disable") {
			t.Fatalf("action %s status %v", action, status)
		}
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !eng.enabled || eng.changes != 3 || eng.downCalls != 0 {
		t.Fatalf("protection lost on client close: %+v", eng)
	}
}

func TestProtectionRejectsUnauthorizedUIDBeforeMutation(t *testing.T) {
	eng := &protectionEngine{}
	server, client := net.Pipe()
	defer client.Close()
	if err := ServeConn(server, eng, 101, 100); err == nil {
		t.Fatal("unauthorized user accepted")
	}
	if eng.changes != 0 {
		t.Fatal("unauthorized protection mutation")
	}
}

type failingStatusEngine struct{ fakeEngine }

func (*failingStatusEngine) Status() (vpn.ConnectionStatus, error) {
	return vpn.ConnectionStatus{Protection: &protection.Status{State: protection.EnforcementError}}, errors.New("inspection failed")
}

func TestStatusErrorKeepsProtectionSnapshot(t *testing.T) {
	server, client := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- ServeConn(server, &failingStatusEngine{}, 100, 100) }()
	h := NewClient(client)
	status, err := h.Status(context.Background())
	if err == nil || status.Protection == nil || status.Protection.State != protection.EnforcementError {
		t.Fatalf("status = %+v, err = %v", status, err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
