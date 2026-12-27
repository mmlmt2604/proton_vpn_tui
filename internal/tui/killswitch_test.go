package tui

import (
	"context"
	"errors"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"proton_vpn_tui/internal/profile"
	"proton_vpn_tui/internal/vpn"
)

func TestApp_StartupChecksHelperStatusBeforePublicIP(t *testing.T) {
	var order []string
	app := NewApp(Deps{
		StrictKillSwitch: true,
		LoadProfiles: func(context.Context) ([]profile.Profile, error) {
			return []profile.Profile{testImportedProfile("nl-1")}, nil
		},
		Status: func(context.Context) (vpn.ConnectionStatus, error) {
			order = append(order, "status")
			return vpn.ConnectionStatus{
				State:      vpn.StateDisconnected,
				Protection: vpn.ProtectionStandard,
			}, nil
		},
		PublicIP: func(context.Context) (string, error) {
			order = append(order, "public_ip")
			return "198.51.100.10", nil
		},
	})

	initMsgs := collectMsgs(app.Init())
	// Public IP must not be called during Init when Status is configured.
	if len(order) != 1 || order[0] != "status" {
		t.Fatalf("Init call order = %v, want [status] before public_ip", order)
	}
	for _, msg := range initMsgs {
		var cmd tea.Cmd
		app, cmd = updateApp(t, app, msg)
		for _, followup := range collectMsgs(cmd) {
			app, _ = updateApp(t, app, followup)
		}
	}
	if strings.Join(order, ",") != "status,public_ip" {
		t.Fatalf("call order = %v, want [status public_ip]", order)
	}
	if view := app.View(); !strings.Contains(view, "kill switch: strict") {
		t.Fatalf("strict mode badge missing before connect:\n%s", view)
	}
}

func TestApp_StartupBlockedSkipsPublicIPAndShowsTrafficBlockedActions(t *testing.T) {
	publicIPCalls := 0
	disconnectCalls := 0
	app := NewApp(Deps{
		LoadProfiles: func(context.Context) ([]profile.Profile, error) {
			return []profile.Profile{testImportedProfile("nl-1")}, nil
		},
		Status: func(context.Context) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{
				State:            vpn.StateError,
				Protection:       vpn.ProtectionBlocked,
				ProtectionDetail: "traffic blocked after helper restart",
				Err:              "previous tunnel cleaned up",
			}, nil
		},
		PublicIP: func(context.Context) (string, error) {
			publicIPCalls++
			return "198.51.100.10", nil
		},
		Disconnect: func(context.Context) error {
			disconnectCalls++
			return nil
		},
	})

	for _, msg := range collectMsgs(app.Init()) {
		var cmd tea.Cmd
		app, cmd = updateApp(t, app, msg)
		for _, followup := range collectMsgs(cmd) {
			app, _ = updateApp(t, app, followup)
		}
	}
	if publicIPCalls != 0 {
		t.Fatalf("public IP called %d times while Traffic blocked, want 0", publicIPCalls)
	}
	if app.screen != screenProfiles {
		t.Fatalf("screen = %v, want profiles", app.screen)
	}
	view := app.View()
	if !strings.Contains(view, "Traffic blocked") || !strings.Contains(view, "disconnect") {
		t.Fatalf("blocked profile list missing Traffic blocked banner/disconnect hint:\n%s", view)
	}
	if app.NeedsDisconnectOnExit() {
		t.Fatal("NeedsDisconnectOnExit must be false while strict Traffic blocked")
	}

	// Pressing 'd' on the blocked selection list triggers deliberate disconnect.
	var cmd tea.Cmd
	app, cmd = updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("d")})
	if cmd == nil {
		t.Fatal("expected disconnect command on 'd' while Traffic blocked")
	}
	app, _ = updateApp(t, app, cmd())
	if disconnectCalls != 1 {
		t.Fatalf("disconnect calls = %d, want 1", disconnectCalls)
	}
	if app.protection != vpn.ProtectionStandard {
		t.Fatalf("protection after disconnect = %q, want standard", app.protection)
	}
}

func TestApp_StrictDashboardReservesDForReleaseAndKeepsProtectionOnExit(t *testing.T) {
	disconnectCalls := 0
	app := NewApp(Deps{
		StrictKillSwitch: true,
		Disconnect: func(context.Context) error {
			disconnectCalls++
			return nil
		},
	})
	app, _ = updateApp(t, app, connStatusMsg{st: vpn.ConnectionStatus{
		State:      vpn.StateConnected,
		Protection: vpn.ProtectionArmed,
		Server:     "NL#1",
		Backend:    "kernel",
	}})

	if app.screen != screenDashboard {
		t.Fatalf("screen = %v, want dashboard", app.screen)
	}
	if app.NeedsDisconnectOnExit() {
		t.Fatal("NeedsDisconnectOnExit must be false for armed strict session")
	}

	view := app.View()
	if !strings.Contains(view, "Kill switch: strict (armed)") {
		t.Fatalf("security panel missing strict kill switch line:\n%s", view)
	}

	// Pressing 'q' on strict dashboard must NOT trigger disconnect.
	app, cmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	if cmd != nil || disconnectCalls != 0 {
		t.Fatalf("'q' must not release strict protection: cmd=%v calls=%d", cmd, disconnectCalls)
	}

	// Pressing 'd' deliberately releases protection.
	app, cmd = updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("d")})
	if cmd == nil {
		t.Fatal("expected disconnect cmd on 'd'")
	}
	app, _ = updateApp(t, app, cmd())
	if disconnectCalls != 1 {
		t.Fatalf("disconnect calls = %d, want 1", disconnectCalls)
	}
	if app.protection != vpn.ProtectionStandard {
		t.Fatalf("protection = %q, want standard", app.protection)
	}
}

func TestApp_LostHelperContactShowsProtectionUnknownAndIgnoresStaleEvents(t *testing.T) {
	app := NewApp(Deps{
		StrictKillSwitch: true,
		Status: func(context.Context) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{}, errors.New("socket closed")
		},
	})
	app, _ = updateApp(t, app, connStatusMsg{st: vpn.ConnectionStatus{
		State:      vpn.StateConnected,
		Protection: vpn.ProtectionArmed,
		Server:     "NL#1",
	}})

	// Stale status error from an older epoch must be ignored.
	app, _ = updateApp(t, app, errMsg{err: errors.New("stale"), op: opStatus, epoch: 999})
	if app.protection != vpn.ProtectionArmed {
		t.Fatalf("stale opStatus error changed protection to %q", app.protection)
	}

	// Current-epoch status error marks Protection unknown.
	app, _ = updateApp(t, app, errMsg{err: errors.New("broken pipe"), op: opStatus, epoch: app.connectionEpoch})
	if app.protection != vpn.ProtectionUnknown {
		t.Fatalf("protection = %q, want unknown", app.protection)
	}
	if view := app.View(); !strings.Contains(view, "Protection unknown") {
		t.Fatalf("view missing Protection unknown:\n%s", view)
	}
	if app.NeedsDisconnectOnExit() {
		t.Fatal("NeedsDisconnectOnExit must be false when strict protection is unknown")
	}
}
