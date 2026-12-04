package tui

import (
	"errors"
	"strings"
	"testing"

	"proton_vpn_tui/internal/protection"
	"proton_vpn_tui/internal/vpn"
)

func TestDashboardDistinguishesProtectionFromRestartGuarantee(t *testing.T) {
	m := dashboardModel{status: vpn.ConnectionStatus{Protection: &protection.Status{State: protection.Blocked, BootProtection: "unverified"}}}
	view := m.securityView()
	if !strings.Contains(view, "Persistent protection: blocked") || !strings.Contains(view, "Restart protection: unverified") {
		t.Fatalf("missing protection state: %q", view)
	}
}

func TestAppShowsCredentialBackendForLogin(t *testing.T) {
	a := NewApp(Deps{CredentialBackend: "file (plaintext files)"})
	a.screen = screenLogin
	if !strings.Contains(a.View().Content, "Credentials: file (plaintext files)") {
		t.Fatal("storage backend missing from login")
	}
}

func TestStatusFailureWithdrawsPositiveProtectionLabel(t *testing.T) {
	failure := errors.New("inspect persistent protection")
	for name, reported := range map[string]*vpn.ConnectionStatus{
		"snapshot":    {Protection: &protection.Status{State: protection.EnforcementError}},
		"no snapshot": {},
	} {
		t.Run(name, func(t *testing.T) {
			a := NewApp(Deps{})
			a.screen = screenDashboard
			a.connectionEpoch = 1
			a.dash.status = vpn.ConnectionStatus{State: vpn.StateConnected, Protection: &protection.Status{State: protection.Connected, Enforced: true}}
			model, cmd := a.Update(errMsg{err: failure, status: reported, op: opStatus, epoch: 1})
			got := model.(App)
			view := got.dash.securityView()
			if !strings.Contains(view, "Persistent protection: enforcement-error") {
				t.Fatalf("stale protection label: %q", view)
			}
			if !got.connectionUnknown || cmd == nil {
				t.Fatal("unknown state must be flagged and polling must continue")
			}
		})
	}
}
