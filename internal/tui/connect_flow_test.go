package tui

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"proton_vpn_tui/internal/api"
	"proton_vpn_tui/internal/profile"
	"proton_vpn_tui/internal/vpn"
)

func TestConnectCommandStopsWhenProgramContextIsCanceled(t *testing.T) {
	operationCtx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	deps := Deps{
		OperationContext: operationCtx,
		Connect: func(ctx context.Context, _ api.LogicalServer) (vpn.ConnectionStatus, error) {
			close(started)
			<-ctx.Done()
			return vpn.ConnectionStatus{}, ctx.Err()
		},
	}
	result := make(chan tea.Msg, 1)
	go func() { result <- deps.connectCmd(api.LogicalServer{Name: "NL#1"}, 2)() }()
	<-started
	cancel()

	select {
	case msg := <-result:
		failed, ok := msg.(operationFailedMsg)
		if !ok || !errors.Is(failed.err, context.Canceled) {
			t.Fatalf("result = %#v, want canceled operation failure", msg)
		}
	case <-time.After(time.Second):
		t.Fatal("connect command did not stop after program context cancellation")
	}
}

func TestServerList_EnterConnectsAndShowsDashboard(t *testing.T) {
	var connectedTo string
	deps := Deps{
		StartLoggedIn: true,
		Connect: func(_ context.Context, s api.LogicalServer) (vpn.ConnectionStatus, error) {
			connectedTo = s.Name
			return vpn.ConnectionStatus{State: vpn.StateConnected, Server: s.Name, Backend: "kernel"}, nil
		},
	}
	app := NewApp(deps)
	model, _ := app.Update(serversLoadedMsg{servers: []api.LogicalServer{{Name: "NL#1", ExitCountry: "NL", Status: 1}}})
	app = model.(App)
	model, cmd := app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	app = model.(App)
	if cmd == nil {
		t.Fatal("expected connect cmd")
	}
	msg := cmd()
	st, ok := msg.(connStatusMsg)
	if !ok {
		t.Fatalf("msg = %T", msg)
	}
	if connectedTo != "NL#1" {
		t.Fatalf("connected to %q", connectedTo)
	}
	model, cmd = app.Update(st)
	app = model.(App)
	if app.screen != screenDashboard {
		t.Fatalf("screen = %v", app.screen)
	}
	if cmd == nil {
		t.Fatal("expected stats tick to be scheduled")
	}
	if v := app.View(); !strings.Contains(v, "NL#1") {
		t.Fatalf("dashboard view = %q", v)
	}
}

func TestDashboard_DisconnectReturnsToServers(t *testing.T) {
	disconnected := false
	deps := Deps{
		StartLoggedIn: true,
		Disconnect: func(context.Context) error {
			disconnected = true
			return nil
		},
	}
	app := NewApp(deps)
	model, _ := app.Update(connStatusMsg{st: vpn.ConnectionStatus{State: vpn.StateConnected, Server: "NL#1"}})
	app = model.(App)
	model, cmd := app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("d")})
	app = model.(App)
	if cmd == nil {
		t.Fatal("expected disconnect cmd")
	}
	msg := cmd()
	if !disconnected {
		t.Fatal("Disconnect dep not called")
	}
	model, _ = app.Update(msg)
	app = model.(App)
	if app.screen != screenServers {
		t.Fatalf("screen = %v", app.screen)
	}
}

func TestServerList_ConnectErrorClearsConnectingMessage(t *testing.T) {
	deps := Deps{
		StartLoggedIn: true,
		Connect: func(context.Context, api.LogicalServer) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{}, errors.New("helper not running")
		},
	}
	app := NewApp(deps)
	model, _ := app.Update(serversLoadedMsg{servers: []api.LogicalServer{{Name: "NL#1", Status: 1}}})
	app = model.(App)
	model, cmd := app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	app = model.(App)
	model, _ = app.Update(cmd())
	app = model.(App)
	if app.screen != screenServers {
		t.Fatalf("screen = %v", app.screen)
	}
	if app.err == nil {
		t.Fatal("expected error surfaced")
	}
	if app.servers.message != "" {
		t.Fatalf("message = %q, want cleared", app.servers.message)
	}
}

func TestApp_ImportedProfileConnectAndDisconnectReturnsToProfiles(t *testing.T) {
	p := testImportedProfile("nl-imported")
	var connected profile.Profile
	app := NewApp(Deps{
		ConnectProfile: func(_ context.Context, got profile.Profile) (vpn.ConnectionStatus, error) {
			connected = got
			return vpn.ConnectionStatus{State: vpn.StateConnected, Server: got.Name, Backend: "kernel"}, nil
		},
		Disconnect: func(context.Context) error { return nil },
	})
	app, _ = updateApp(t, app, profilesLoadedMsg{profiles: []profile.Profile{p}})

	app, cmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("expected profile connect cmd")
	}
	app, _ = updateApp(t, app, cmd())
	if connected.Name != p.Name || app.screen != screenDashboard {
		t.Fatalf("connected=%q screen=%v", connected.Name, app.screen)
	}
	if app.profiles.current != p.Name || app.servers.current != p.Name {
		t.Fatalf("current markers profiles/API = %q/%q", app.profiles.current, app.servers.current)
	}

	app, cmd = updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("d")})
	if cmd == nil {
		t.Fatal("expected disconnect cmd")
	}
	app, _ = updateApp(t, app, cmd())
	if app.screen != screenProfiles || app.selection != selectionProfiles {
		t.Fatalf("screen/selection = %v/%v, want profiles/profile mode", app.screen, app.selection)
	}
	if app.profiles.current != "" || app.servers.current != "" {
		t.Fatalf("stale current markers profiles/API = %q/%q", app.profiles.current, app.servers.current)
	}
	if app.profiles.message != "disconnected" {
		t.Fatalf("profile message = %q, want disconnected", app.profiles.message)
	}
}

func TestApp_ImportedProfileConnectErrorClearsBusyMessage(t *testing.T) {
	p := testImportedProfile("nl-imported")
	app := NewApp(Deps{ConnectProfile: func(context.Context, profile.Profile) (vpn.ConnectionStatus, error) {
		return vpn.ConnectionStatus{}, errors.New("helper not running")
	}})
	app, _ = updateApp(t, app, profilesLoadedMsg{profiles: []profile.Profile{p}})
	app, cmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	app, _ = updateApp(t, app, cmd())
	if app.screen != screenProfiles || len(app.profiles.profiles) != 1 {
		t.Fatalf("screen=%v profiles=%d", app.screen, len(app.profiles.profiles))
	}
	if app.err == nil || app.profiles.message != "" {
		t.Fatalf("err=%v message=%q", app.err, app.profiles.message)
	}
}

func TestApp_ProfileConnectCannotBeAbandonedBeforeResult(t *testing.T) {
	p := testImportedProfile("nl-imported")
	deps := Deps{ConnectProfile: func(_ context.Context, got profile.Profile) (vpn.ConnectionStatus, error) {
		return vpn.ConnectionStatus{State: vpn.StateConnected, Server: got.Name, Backend: "kernel"}, nil
	}}
	app := NewApp(deps)
	app, _ = updateApp(t, app, profilesLoadedMsg{profiles: []profile.Profile{p}})
	app, connectCmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	if connectCmd == nil {
		t.Fatal("expected profile connect cmd")
	}

	app, methodCmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("m")})
	if methodCmd != nil || app.screen != screenProfiles || !app.connectionPending {
		t.Fatalf("pending connect was abandoned: cmd=%v screen=%v pending=%v", methodCmd != nil, app.screen, app.connectionPending)
	}

	app, _ = updateApp(t, app, connectCmd())
	if app.screen != screenDashboard {
		t.Fatalf("completed connect screen = %v, want dashboard", app.screen)
	}
	if app.selection != selectionProfiles {
		t.Fatalf("selection = %v, want profile mode", app.selection)
	}
	if !app.connected || app.server != p.Name {
		t.Fatalf("connection state connected=%v server=%q", app.connected, app.server)
	}
	if view := app.View(); !strings.Contains(view, "imported WireGuard profiles") {
		t.Fatalf("profile connection header mislabeled:\n%s", view)
	}
}

func TestApp_TwoAPIConnectResultsOutOfOrderOnlyNewestApplies(t *testing.T) {
	deps := Deps{
		StartLoggedIn: true,
		Connect: func(_ context.Context, server api.LogicalServer) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{State: vpn.StateConnected, Server: server.Name, Backend: "kernel"}, nil
		},
	}
	app := NewApp(deps)
	app, _ = updateApp(t, app, profilesLoadedMsg{})
	app, _ = updateApp(t, app, serversLoadedMsg{servers: []api.LogicalServer{
		{Name: "A", Status: 1},
		{Name: "B", Status: 1},
	}, acct: api.VPNAccount{MaxTier: 2}})

	// The UI serializes connects, but the epoch gate remains defense in depth
	// for results already queued by two generations.
	epochA := nextConnectionEpoch(app.connectionEpoch)
	connectA := deps.connectCmd(api.LogicalServer{Name: "A"}, epochA)
	epochB := nextConnectionEpoch(epochA)
	connectB := deps.connectCmd(api.LogicalServer{Name: "B"}, epochB)
	app.connectionEpoch = epochB
	app.connectionPending = true

	app, _ = updateApp(t, app, connectB())
	if app.server != "B" || app.screen != screenDashboard {
		t.Fatalf("newest result server/screen = %q/%v", app.server, app.screen)
	}
	app, _ = updateApp(t, app, connectA())
	if app.server != "B" || app.screen != screenDashboard {
		t.Fatalf("stale result overwrote newest: server/screen = %q/%v", app.server, app.screen)
	}
}

func TestApp_TwoAPIConnectErrorsOutOfOrderOnlyNewestApplies(t *testing.T) {
	deps := Deps{
		StartLoggedIn: true,
		Connect: func(_ context.Context, server api.LogicalServer) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{}, errors.New("connect " + server.Name + " failed")
		},
		Status: func(context.Context) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{State: vpn.StateDisconnected}, nil
		},
	}
	app := NewApp(deps)
	app, _ = updateApp(t, app, profilesLoadedMsg{})
	app, _ = updateApp(t, app, serversLoadedMsg{servers: []api.LogicalServer{
		{Name: "A", Status: 1},
		{Name: "B", Status: 1},
	}, acct: api.VPNAccount{MaxTier: 2}})

	epochA := nextConnectionEpoch(app.connectionEpoch)
	connectA := deps.connectCmd(api.LogicalServer{Name: "A"}, epochA)
	epochB := nextConnectionEpoch(epochA)
	connectB := deps.connectCmd(api.LogicalServer{Name: "B"}, epochB)
	app.connectionEpoch = epochB
	app.connectionPending = true
	app.servers.message = "connecting to B..."

	app, _ = updateApp(t, app, connectA())
	if app.err != nil || app.servers.message != "connecting to B..." {
		t.Fatalf("stale error mutated newest operation: err=%v message=%q", app.err, app.servers.message)
	}
	app, _ = updateApp(t, app, connectB())
	if app.err == nil || app.err.Error() != "connect B failed" || app.servers.message != "" {
		t.Fatalf("newest error not applied: err=%v message=%q", app.err, app.servers.message)
	}
}

func TestApp_PendingProfileConnectBlocksAbandonAndSecondConnect(t *testing.T) {
	a := testImportedProfile("a-profile")
	b := testImportedProfile("b-profile")
	connectCalls := 0
	app := NewApp(Deps{ConnectProfile: func(_ context.Context, got profile.Profile) (vpn.ConnectionStatus, error) {
		connectCalls++
		return vpn.ConnectionStatus{}, errors.New("connect " + got.Name + " failed")
	}})
	app, _ = updateApp(t, app, profilesLoadedMsg{profiles: []profile.Profile{a, b}})
	app, connectA := updateApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	if connectA == nil || !app.connectionPending {
		t.Fatalf("connect A cmd=%v pending=%v", connectA != nil, app.connectionPending)
	}
	if footer := app.footerView(84); !strings.Contains(footer, "connection operation in progress") || strings.Contains(footer, "methods") {
		t.Fatalf("pending connect footer is unsafe: %q", footer)
	}

	// Cursor movement is harmless, but no key may abandon the owner or start B.
	app, _ = updateApp(t, app, tea.KeyMsg{Type: tea.KeyDown})
	if app.profiles.index != 1 {
		t.Fatalf("cursor movement blocked: index=%d", app.profiles.index)
	}
	for _, key := range []tea.KeyMsg{
		{Type: tea.KeyEnter},
		{Type: tea.KeyRunes, Runes: []rune("m")},
		{Type: tea.KeyRunes, Runes: []rune("i")},
		{Type: tea.KeyEsc},
	} {
		var cmd tea.Cmd
		app, cmd = updateApp(t, app, key)
		if cmd != nil || app.screen != screenProfiles || !app.connectionPending {
			t.Fatalf("pending connect allowed %q: cmd=%v screen=%v pending=%v", key.String(), cmd != nil, app.screen, app.connectionPending)
		}
	}
	_, quitCmd := app.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if quitCmd == nil {
		t.Fatal("pending connect blocked Ctrl+C")
	}
	if _, ok := quitCmd().(tea.QuitMsg); !ok {
		t.Fatalf("pending connect Ctrl+C emitted %T, want tea.QuitMsg", quitCmd())
	}
	if connectCalls != 0 {
		t.Fatalf("a second connect ran before A completed: calls=%d", connectCalls)
	}

	app, _ = updateApp(t, app, connectA())
	if app.connectionPending || connectCalls != 1 || app.err == nil {
		t.Fatalf("completion pending=%v calls=%d err=%v", app.connectionPending, connectCalls, app.err)
	}
	app, methodCmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("m")})
	if methodCmd == nil {
		t.Fatal("method navigation stayed blocked after completion")
	}
	app, _ = updateApp(t, app, methodCmd())
	if app.screen != screenAuthMethod {
		t.Fatalf("screen after completed navigation = %v", app.screen)
	}
}

func TestApp_PendingDisconnectBlocksQuitSwitchAndEscape(t *testing.T) {
	disconnectCalls := 0
	app := connectedApp(t, Deps{
		StartLoggedIn: true,
		Disconnect: func(context.Context) error {
			disconnectCalls++
			return errors.New("disconnect failed")
		},
		Status: func(context.Context) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{State: vpn.StateConnected, Server: "NL#1"}, nil
		},
	})
	app, disconnectCmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("d")})
	if disconnectCmd == nil || !app.connectionPending {
		t.Fatalf("disconnect cmd=%v pending=%v", disconnectCmd != nil, app.connectionPending)
	}
	if footer := app.footerView(84); !strings.Contains(footer, "connection operation in progress") || strings.Contains(footer, "switch") {
		t.Fatalf("pending disconnect footer is unsafe: %q", footer)
	}
	for _, key := range []tea.KeyMsg{
		{Type: tea.KeyRunes, Runes: []rune("s")},
		{Type: tea.KeyEsc},
	} {
		var cmd tea.Cmd
		app, cmd = updateApp(t, app, key)
		if cmd != nil || app.screen != screenDashboard || !app.connectionPending {
			t.Fatalf("pending disconnect allowed %q: cmd=%v screen=%v pending=%v", key.String(), cmd != nil, app.screen, app.connectionPending)
		}
	}
	_, quitCmd := app.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if quitCmd == nil {
		t.Fatal("pending disconnect blocked Ctrl+C")
	}
	if _, ok := quitCmd().(tea.QuitMsg); !ok {
		t.Fatalf("pending disconnect Ctrl+C emitted %T, want tea.QuitMsg", quitCmd())
	}
	if disconnectCalls != 0 {
		t.Fatalf("disconnect command ran early: calls=%d", disconnectCalls)
	}

	app, _ = updateApp(t, app, disconnectCmd())
	if app.connectionPending || disconnectCalls != 1 || app.err == nil {
		t.Fatalf("completion pending=%v calls=%d err=%v", app.connectionPending, disconnectCalls, app.err)
	}
	app, switchCmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("s")})
	if switchCmd == nil {
		t.Fatal("switch stayed blocked after disconnect completion")
	}
}

func TestApp_FailedAPISwitchReconcilesAuthoritativeConnectedServer(t *testing.T) {
	statusCalls := 0
	app := connectedApp(t, Deps{
		StartLoggedIn: true,
		Connect: func(context.Context, api.LogicalServer) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{}, errors.New("switch failed")
		},
		Status: func(context.Context) (vpn.ConnectionStatus, error) {
			statusCalls++
			return vpn.ConnectionStatus{State: vpn.StateConnected, Server: "ACTUAL", Backend: "kernel"}, nil
		},
	})
	app, switchCmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("s")})
	app, _ = updateApp(t, app, switchCmd())
	app.servers.servers = []api.LogicalServer{{Name: "NL#1", Status: 1}, {Name: "US#1", Status: 1}}
	app, _ = updateApp(t, app, tea.KeyMsg{Type: tea.KeyDown})
	app, connectCmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	app, _ = updateApp(t, app, connectCmd())

	if statusCalls != 1 || app.connectionPending || app.connectionUnknown {
		t.Fatalf("status calls=%d pending=%v unknown=%v", statusCalls, app.connectionPending, app.connectionUnknown)
	}
	if app.screen != screenServers || !app.connected || app.server != "ACTUAL" {
		t.Fatalf("screen/connected/server = %v/%v/%q", app.screen, app.connected, app.server)
	}
	if app.servers.current != "ACTUAL" || app.profiles.current != "ACTUAL" {
		t.Fatalf("current markers API/profile = %q/%q", app.servers.current, app.profiles.current)
	}
	if app.err == nil || !strings.Contains(app.err.Error(), "switch failed") {
		t.Fatalf("mutation error not retained: %v", app.err)
	}
}

func TestApp_FailedProfileSwitchReconcilesExistingConnection(t *testing.T) {
	a := testImportedProfile("a-profile")
	b := testImportedProfile("b-profile")
	statusCalls := 0
	app := NewApp(Deps{
		ConnectProfile: func(context.Context, profile.Profile) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{}, errors.New("profile switch failed")
		},
		Status: func(context.Context) (vpn.ConnectionStatus, error) {
			statusCalls++
			return vpn.ConnectionStatus{State: vpn.StateConnected, Server: a.Name, Backend: "kernel"}, nil
		},
	})
	app, _ = updateApp(t, app, profilesLoadedMsg{profiles: []profile.Profile{a, b}})
	app, _ = updateApp(t, app, connStatusMsg{st: vpn.ConnectionStatus{State: vpn.StateConnected, Server: a.Name}})
	app, switchCmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("s")})
	app, _ = updateApp(t, app, switchCmd())
	app, _ = updateApp(t, app, tea.KeyMsg{Type: tea.KeyDown})
	app, connectCmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	app, _ = updateApp(t, app, connectCmd())

	if statusCalls != 1 || app.screen != screenProfiles || !app.connected || app.server != a.Name {
		t.Fatalf("status/screen/connected/server = %d/%v/%v/%q", statusCalls, app.screen, app.connected, app.server)
	}
	if app.profiles.current != a.Name || app.connectionPending || app.connectionUnknown {
		t.Fatalf("marker=%q pending=%v unknown=%v", app.profiles.current, app.connectionPending, app.connectionUnknown)
	}
}

func TestApp_FailedDisconnectReconcilesActualDisconnectedState(t *testing.T) {
	app := connectedApp(t, Deps{
		StartLoggedIn: true,
		Disconnect:    func(context.Context) error { return errors.New("disconnect reported failure") },
		Status: func(context.Context) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{State: vpn.StateDisconnected}, nil
		},
	})
	app, disconnectCmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("d")})
	app, _ = updateApp(t, app, disconnectCmd())

	if app.connectionPending || app.connectionUnknown || app.connected || app.server != "" {
		t.Fatalf("pending/unknown/connected/server = %v/%v/%v/%q", app.connectionPending, app.connectionUnknown, app.connected, app.server)
	}
	if app.screen != screenServers || app.servers.current != "" || app.profiles.current != "" {
		t.Fatalf("screen/markers = %v/%q/%q", app.screen, app.servers.current, app.profiles.current)
	}
	if strings.Contains(app.View(), "vpn: connected") {
		t.Fatalf("failed disconnect left stale green UI:\n%s", app.View())
	}
}

func TestApp_ReconciliationFailureMarksConnectionStateUnknown(t *testing.T) {
	disconnectCalls := 0
	app := connectedApp(t, Deps{
		StartLoggedIn: true,
		Disconnect: func(context.Context) error {
			disconnectCalls++
			return errors.New("disconnect failed")
		},
		Status: func(context.Context) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{}, errors.New("status unavailable")
		},
	})
	app, disconnectCmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("d")})
	app, _ = updateApp(t, app, disconnectCmd())

	if !app.connectionUnknown || app.connectionPending || app.connected || app.server != "" {
		t.Fatalf("unknown/pending/connected/server = %v/%v/%v/%q", app.connectionUnknown, app.connectionPending, app.connected, app.server)
	}
	if app.screen == screenDashboard || app.servers.current != "" || app.profiles.current != "" {
		t.Fatalf("unsafe screen/markers = %v/%q/%q", app.screen, app.servers.current, app.profiles.current)
	}
	view := app.View()
	if !strings.Contains(view, "vpn: state unknown") || strings.Contains(view, "vpn: connected") {
		t.Fatalf("unknown header is unsafe:\n%s", view)
	}

	_, quitCmd := app.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if quitCmd == nil {
		t.Fatal("unknown state did not return quit teardown command")
	}
	quitCmd()
	if disconnectCalls != 1 {
		t.Fatalf("disconnect calls before exit cleanup = %d, want reconciliation attempt only", disconnectCalls)
	}
	if err := app.DisconnectOnExit(context.Background()); err == nil {
		t.Fatal("expected exit cleanup disconnect failure")
	}
	if disconnectCalls != 2 {
		t.Fatalf("disconnect calls = %d, want reconciliation attempt plus quit teardown", disconnectCalls)
	}
}

// collectMsgs executes cmd, expanding tea.Batch, and returns every produced msg.
func collectMsgs(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		var out []tea.Msg
		for _, c := range batch {
			out = append(out, collectMsgs(c)...)
		}
		return out
	}
	return []tea.Msg{msg}
}

func TestStatsTick_RefreshesStatusOnDashboard(t *testing.T) {
	calls := 0
	deps := Deps{
		StartLoggedIn: true,
		Status: func(context.Context) (vpn.ConnectionStatus, error) {
			calls++
			return vpn.ConnectionStatus{State: vpn.StateConnected, RxBytes: 100}, nil
		},
	}
	app := NewApp(deps)
	model, _ := app.Update(connStatusMsg{st: vpn.ConnectionStatus{State: vpn.StateConnected}})
	app = model.(App)
	model, cmd := app.Update(statsTickMsg(time.Time{}))
	app = model.(App)
	if cmd == nil {
		t.Fatal("expected status cmd")
	}
	for _, msg := range collectMsgs(cmd) {
		model, _ = app.Update(msg)
		app = model.(App)
	}
	if calls != 1 {
		t.Fatalf("status calls = %d", calls)
	}
	if app.dash.status.RxBytes != 100 {
		t.Fatalf("rx = %d", app.dash.status.RxBytes)
	}
}
