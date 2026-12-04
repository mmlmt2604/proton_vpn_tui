package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"proton_vpn_tui/internal/api"
	"proton_vpn_tui/internal/diag"
	"proton_vpn_tui/internal/profile"
	"proton_vpn_tui/internal/vpn"
)

func connectedApp(t *testing.T, deps Deps) App {
	t.Helper()
	app := NewApp(deps)
	model, _ := app.Update(serversLoadedMsg{servers: []api.LogicalServer{{Name: "NL#1", ExitCountry: "NL", Status: 1}}})
	app = model.(App)
	model, _ = app.Update(connStatusMsg{st: vpn.ConnectionStatus{State: vpn.StateConnected, Server: "NL#1", Backend: "kernel"}})
	return model.(App)
}

func TestHeader_ShowsAccountAndConnectionStatus(t *testing.T) {
	app := NewApp(Deps{StartLoggedIn: true, Username: "mike"})
	if v := app.View().Content; !strings.Contains(v, "logged in as mike") || !strings.Contains(v, "vpn: disconnected") {
		t.Fatalf("header = %q", v)
	}
	model, _ := app.Update(serversLoadedMsg{acct: api.VPNAccount{PlanName: "Proton Free"}})
	app = model.(App)
	model, _ = app.Update(connStatusMsg{st: vpn.ConnectionStatus{State: vpn.StateConnected, Server: "NL#1"}})
	app = model.(App)
	v := app.View().Content
	if !strings.Contains(v, "plan: Proton Free") || !strings.Contains(v, "vpn: connected to NL#1") {
		t.Fatalf("header = %q", v)
	}
}

func TestHeader_ShowsAccountEmailAndPlanTitle(t *testing.T) {
	app := NewApp(Deps{StartLoggedIn: true, Username: "mike"})
	model, _ := app.Update(userMsg{u: api.User{Name: "mike", Email: "miketest084@gmail.com"}})
	app = model.(App)
	model, _ = app.Update(serversLoadedMsg{acct: api.VPNAccount{PlanName: "vpn2024"}})
	app = model.(App)
	v := app.View().Content
	if !strings.Contains(v, "logged in as miketest084@gmail.com") || !strings.Contains(v, "plan: VPN Plus") {
		t.Fatalf("header = %q", v)
	}
}

func TestHeader_NotLoggedIn(t *testing.T) {
	app := NewApp(Deps{})
	if v := app.View().Content; !strings.Contains(v, "not logged in") {
		t.Fatalf("header = %q", v)
	}
}

func TestDashboard_SwitchKeyOpensServerListAndEscReturns(t *testing.T) {
	app := connectedApp(t, Deps{StartLoggedIn: true})
	model, cmd := app.Update(tea.KeyPressMsg{Code: 's', Text: "s"})
	app = model.(App)
	if cmd == nil {
		t.Fatal("expected switch cmd")
	}
	model, _ = app.Update(cmd())
	app = model.(App)
	if app.screen != screenServers {
		t.Fatalf("screen = %v", app.screen)
	}
	if !strings.Contains(app.View().Content, "[connected]") {
		t.Fatalf("view should mark current server:\n%s", app.View().Content)
	}
	model, _ = app.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	app = model.(App)
	if app.screen != screenDashboard {
		t.Fatalf("esc should return to dashboard, screen = %v", app.screen)
	}
}

func TestApp_DashboardSwitchUsesProfileListAndEscReturns(t *testing.T) {
	p := testImportedProfile("nl-imported")
	app := NewApp(Deps{})
	app, _ = updateApp(t, app, profilesLoadedMsg{profiles: []profile.Profile{p}})
	app, _ = updateApp(t, app, connStatusMsg{st: vpn.ConnectionStatus{
		State: vpn.StateConnected, Server: p.Name, Backend: "kernel",
	}})

	app, cmd := updateApp(t, app, tea.KeyPressMsg{Code: 's', Text: "s"})
	if cmd == nil {
		t.Fatal("expected switch command")
	}
	app, _ = updateApp(t, app, cmd())
	if app.screen != screenProfiles || app.selection != selectionProfiles {
		t.Fatalf("screen/selection = %v/%v, want profiles/profile mode", app.screen, app.selection)
	}
	if !strings.Contains(app.profiles.message, "select a profile") || !strings.Contains(app.View().Content, "[connected]") {
		t.Fatalf("replacement profile view missing guidance/current marker:\n%s", app.View().Content)
	}

	app, _ = updateApp(t, app, tea.KeyPressMsg{Code: tea.KeyEsc})
	if app.screen != screenDashboard {
		t.Fatalf("Esc screen = %v, want dashboard", app.screen)
	}
}

func TestApp_ProfileDashboardFooterSaysSwitchProfile(t *testing.T) {
	p := testImportedProfile("nl-imported")
	app := NewApp(Deps{})
	app, _ = updateApp(t, app, profilesLoadedMsg{profiles: []profile.Profile{p}})
	app, _ = updateApp(t, app, connStatusMsg{st: vpn.ConnectionStatus{
		State: vpn.StateConnected, Server: p.Name,
	}})
	view := app.View().Content
	if !strings.Contains(view, "switch profile") || strings.Contains(view, "switch server") {
		t.Fatalf("profile dashboard footer uses wrong selection label:\n%s", view)
	}
}

func TestApp_DelayedStatusAfterDashboardSwitchDoesNotLeaveSelectionList(t *testing.T) {
	deps := Deps{
		StartLoggedIn: true,
		Status: func(context.Context) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{State: vpn.StateConnected, Server: "NL#1", RxBytes: 2048}, nil
		},
	}
	app := connectedApp(t, deps)
	_, statusCmd := updateApp(t, app, statsTickMsg(time.Time{}))
	if statusCmd == nil {
		t.Fatal("expected status batch")
	}
	var delayed tea.Msg
	for _, msg := range collectMsgs(statusCmd) {
		if status, ok := msg.(connStatusMsg); ok {
			delayed = status
		}
	}
	if delayed == nil {
		t.Fatal("status batch did not contain connection status")
	}

	app, switchCmd := updateApp(t, app, tea.KeyPressMsg{Code: 's', Text: "s"})
	app, _ = updateApp(t, app, switchCmd())
	if app.screen != screenServers {
		t.Fatalf("screen before delayed status = %v, want servers", app.screen)
	}
	app, _ = updateApp(t, app, delayed)
	if app.screen != screenServers {
		t.Fatalf("delayed status reopened screen = %v, want servers", app.screen)
	}
	if app.dash.status.RxBytes != 0 {
		t.Fatalf("invalidated dashboard status mutated data: rx=%d", app.dash.status.RxBytes)
	}
}

func TestApp_StatusFromBeforeNewConnectCannotOverwriteConnectResult(t *testing.T) {
	deps := Deps{
		StartLoggedIn: true,
		Status: func(context.Context) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{State: vpn.StateConnected, Server: "NL#1", RxBytes: 1024}, nil
		},
		Connect: func(_ context.Context, server api.LogicalServer) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{State: vpn.StateConnected, Server: server.Name, RxBytes: 4096}, nil
		},
	}
	app := connectedApp(t, deps)
	_, statusBatch := updateApp(t, app, statsTickMsg(time.Time{}))
	var statusA tea.Msg
	for _, msg := range collectMsgs(statusBatch) {
		if _, ok := msg.(connStatusMsg); ok {
			statusA = msg
		}
	}
	if statusA == nil {
		t.Fatal("missing delayed status A")
	}

	app, switchCmd := updateApp(t, app, tea.KeyPressMsg{Code: 's', Text: "s"})
	app, _ = updateApp(t, app, switchCmd())
	app.servers.servers = append(app.servers.servers, api.LogicalServer{Name: "DE#1", Status: 1})
	app, connectB := updateApp(t, app, tea.KeyPressMsg{Code: tea.KeyEnter})
	if connectB == nil {
		t.Fatal("expected connect B command")
	}
	app, _ = updateApp(t, app, connectB())
	if app.server != "DE#1" || app.dash.status.RxBytes != 4096 {
		t.Fatalf("connect B state server/rx = %q/%d", app.server, app.dash.status.RxBytes)
	}

	app, _ = updateApp(t, app, statusA)
	if app.server != "DE#1" || app.dash.status.RxBytes != 4096 || app.screen != screenDashboard {
		t.Fatalf("status A overwrote connect B: server/rx/screen = %q/%d/%v", app.server, app.dash.status.RxBytes, app.screen)
	}
}

func TestApp_ProfileListMethodChooserDoesNotDestroyAPISession(t *testing.T) {
	p := testImportedProfile("nl-imported")
	app := NewApp(Deps{StartLoggedIn: true, Username: "api-user"})
	app, _ = updateApp(t, app, profilesLoadedMsg{profiles: []profile.Profile{p}})
	app, cmd := updateApp(t, app, tea.KeyPressMsg{Code: 'm', Text: "m"})
	app, _ = updateApp(t, app, cmd())
	if app.screen != screenAuthMethod || !app.loggedIn {
		t.Fatalf("screen=%v loggedIn=%v", app.screen, app.loggedIn)
	}

	app.auth.index = 1
	app, cmd = updateApp(t, app, tea.KeyPressMsg{Code: tea.KeyEnter})
	app, _ = updateApp(t, app, cmd())
	if app.screen != screenServers || !app.loggedIn || app.username != "api-user" {
		t.Fatalf("screen=%v loggedIn=%v username=%q", app.screen, app.loggedIn, app.username)
	}
}

func TestApp_APIChooserRecommendedReturnsToExistingProfiles(t *testing.T) {
	p := testImportedProfile("nl-imported")
	app := NewApp(Deps{StartLoggedIn: true, Username: "api-user"})
	app, _ = updateApp(t, app, profilesLoadedMsg{profiles: []profile.Profile{p}})

	app, methodCmd := updateApp(t, app, tea.KeyPressMsg{Code: 'm', Text: "m"})
	app, _ = updateApp(t, app, methodCmd())
	app.auth.index = 1
	app, apiCmd := updateApp(t, app, tea.KeyPressMsg{Code: tea.KeyEnter})
	app, _ = updateApp(t, app, apiCmd())
	if app.screen != screenServers {
		t.Fatalf("API selection screen = %v", app.screen)
	}

	app, _ = updateApp(t, app, tea.KeyPressMsg{Code: 'm', Text: "m"})
	app, _ = updateApp(t, app, tea.KeyPressMsg{Code: tea.KeyUp})
	app, importCmd := updateApp(t, app, tea.KeyPressMsg{Code: tea.KeyEnter})
	app, _ = updateApp(t, app, importCmd())
	if app.screen != screenProfiles || app.selection != selectionProfiles {
		t.Fatalf("recommended selection screen/mode = %v/%v, want existing profiles", app.screen, app.selection)
	}
	if len(app.profiles.profiles) != 1 || app.profiles.profiles[0].Name != p.Name {
		t.Fatalf("profiles = %#v", app.profiles.profiles)
	}
}

func TestServerList_EnterWhileConnectedSwitches(t *testing.T) {
	var connectedTo string
	deps := Deps{
		StartLoggedIn: true,
		Connect: func(_ context.Context, s api.LogicalServer) (vpn.ConnectionStatus, error) {
			connectedTo = s.Name
			return vpn.ConnectionStatus{State: vpn.StateConnected, Server: s.Name}, nil
		},
	}
	app := NewApp(deps)
	servers := []api.LogicalServer{{Name: "DE#1", ExitCountry: "DE", Status: 1}, {Name: "NL#1", ExitCountry: "NL", Status: 1}}
	model, _ := app.Update(serversLoadedMsg{servers: servers})
	app = model.(App)
	model, _ = app.Update(connStatusMsg{st: vpn.ConnectionStatus{State: vpn.StateConnected, Server: "NL#1"}})
	app = model.(App)
	model, _ = app.Update(switchServersMsg{})
	app = model.(App)
	model, cmd := app.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	app = model.(App)
	if !strings.Contains(app.servers.message, "switching to DE#1") {
		t.Fatalf("message = %q", app.servers.message)
	}
	if cmd == nil {
		t.Fatal("expected connect cmd")
	}
	cmd()
	if connectedTo != "DE#1" {
		t.Fatalf("connected to %q", connectedTo)
	}
}

func TestConnect_TriggersLeakCheckAndShowsResult(t *testing.T) {
	deps := Deps{
		StartLoggedIn: true,
		CheckLeaks: func(context.Context) (diag.LeakReport, error) {
			return diag.LeakReport{
				DNSServers: []string{"8.8.8.8"},
				DNSLeaks:   []diag.DNSLeakRoute{{Resolver: "8.8.8.8", Interface: "eth0"}},
				IPv6Routes: []string{"eth0"}, IPv6Addrs: []string{"2001:db8::1"}, IPv6Leak: true,
			}, nil
		},
		Latency: func(context.Context) (time.Duration, error) { return 42 * time.Millisecond, nil },
	}
	app := NewApp(deps)
	model, cmd := app.Update(connStatusMsg{st: vpn.ConnectionStatus{State: vpn.StateConnected, Server: "NL#1"}})
	app = model.(App)
	if cmd == nil {
		t.Fatal("expected leak/latency cmds on connect")
	}
	// Feed the probe results directly rather than executing the batch, which
	// also contains the 2s stats tick.
	rep, _ := deps.CheckLeaks(context.Background())
	lat, _ := deps.Latency(context.Background())
	for _, msg := range []tea.Msg{leakMsg{rep: rep}, latencyMsg{d: lat}} {
		model, _ = app.Update(msg)
		app = model.(App)
	}
	model, _ = app.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	app = model.(App)
	v := ansi.Strip(app.View().Content)
	if !strings.Contains(v, "DNS: LEAK") || !strings.Contains(v, "8.8.8.8 via eth0") || !strings.Contains(v, "IPv6: LEAK") {
		t.Fatalf("view missing leak results:\n%s", v)
	}
	if !strings.Contains(v, "Latency: 42ms") {
		t.Fatalf("view missing latency:\n%s", v)
	}
}

func TestDashboard_ShowsRoutedDNS(t *testing.T) {
	app := NewApp(Deps{StartLoggedIn: true})
	model, _ := app.Update(connStatusMsg{st: vpn.ConnectionStatus{State: vpn.StateConnected, Server: "NL#1"}})
	app = model.(App)
	model, _ = app.Update(leakMsg{rep: diag.LeakReport{
		DNSServers: []string{"10.2.0.1", "2a07:b944::2:1"},
	}})
	app = model.(App)

	v := app.View().Content
	if !strings.Contains(v, "DNS: routed through pvpn0") {
		t.Fatalf("view missing routed DNS result:\n%s", v)
	}
	if strings.Contains(v, "DNS: LEAK") {
		t.Fatalf("safe DNS result shown as leak:\n%s", v)
	}
}

func TestDashboard_ShowsVPNIPLoadAndTotalTraffic(t *testing.T) {
	app := NewApp(Deps{StartLoggedIn: true})
	model, _ := app.Update(connStatusMsg{st: vpn.ConnectionStatus{
		State: vpn.StateConnected, Server: "NL#1", ExitIP: "185.159.157.1",
		ServerLoad: 42, RxBytes: 3 * 1024, TxBytes: 1024,
	}})
	app = model.(App)
	v := app.View().Content
	for _, want := range []string{"vpn ip", "185.159.157.1", "load", "42%", "total traffic", "4.0 KiB"} {
		if !strings.Contains(v, want) {
			t.Fatalf("view missing %q:\n%s", want, v)
		}
	}
}

func TestDashboard_ShowsLocationJitterAndLoss(t *testing.T) {
	app := NewApp(Deps{StartLoggedIn: true})
	model, _ := app.Update(connStatusMsg{st: vpn.ConnectionStatus{
		State: vpn.StateConnected, Server: "NL#1", City: "Amsterdam", Country: "NL",
	}})
	app = model.(App)
	// Two replies and one failed probe: loss 33%, jitter |50-40| = 10ms.
	for _, msg := range []tea.Msg{
		latencyMsg{d: 40 * time.Millisecond},
		latencyMsg{d: 50 * time.Millisecond},
		latencyMsg{err: context.DeadlineExceeded},
	} {
		model, _ = app.Update(msg)
		app = model.(App)
	}
	v := app.View().Content
	for _, want := range []string{"location", "Amsterdam, NL", "loss 33%", "jitter 10ms"} {
		if !strings.Contains(v, want) {
			t.Fatalf("view missing %q:\n%s", want, v)
		}
	}
}

func TestDashboard_PublicIPVerification(t *testing.T) {
	app := NewApp(Deps{StartLoggedIn: true})
	// Baseline sampled before the tunnel exists.
	model, _ := app.Update(publicIPMsg{ip: "84.1.1.1", real: true})
	app = model.(App)
	model, _ = app.Update(connStatusMsg{st: vpn.ConnectionStatus{State: vpn.StateConnected, Server: "NL#1"}})
	app = model.(App)
	model, _ = app.Update(publicIPMsg{ip: "185.159.157.1"})
	app = model.(App)
	v := app.View().Content
	if !strings.Contains(v, "✓ Public IP: 185.159.157.1") || !strings.Contains(v, "was 84.1.1.1") {
		t.Fatalf("view missing verified public ip:\n%s", v)
	}
	// Same IP through the "tunnel" means traffic is bypassing it.
	model, _ = app.Update(publicIPMsg{ip: "84.1.1.1"})
	app = model.(App)
	if v := app.View().Content; !strings.Contains(v, "UNCHANGED") {
		t.Fatalf("view should flag unchanged public ip:\n%s", v)
	}
}

func TestDashboard_EventLogRecordsSession(t *testing.T) {
	app := NewApp(Deps{StartLoggedIn: true})
	model, _ := app.Update(connStatusMsg{st: vpn.ConnectionStatus{State: vpn.StateConnected, Server: "NL#1", Backend: "kernel"}})
	app = model.(App)
	model, _ = app.Update(leakMsg{rep: diag.LeakReport{}})
	app = model.(App)
	v := app.View().Content
	for _, want := range []string{"log", "connected to NL#1", "leak check: ok"} {
		if !strings.Contains(v, want) {
			t.Fatalf("view missing %q:\n%s", want, v)
		}
	}
}

func TestDashboard_ShowsEndpointFeaturesPeakAvg(t *testing.T) {
	app := NewApp(Deps{StartLoggedIn: true})
	st := vpn.ConnectionStatus{
		State: vpn.StateConnected, Server: "NL#1",
		Endpoint: "203.0.113.10:51820", MTU: 1420,
		Features: int(api.FeatureP2P | api.FeatureStreaming),
		Since:    time.Now().Add(-10 * time.Second),
	}
	model, _ := app.Update(connStatusMsg{st: st})
	app = model.(App)
	st.RxBytes, st.TxBytes = 40960, 10240
	model, _ = app.Update(connStatusMsg{st: st})
	app = model.(App)
	v := app.View().Content
	for _, want := range []string{"endpoint", "203.0.113.10:51820", "mtu 1420", "p2p · streaming", "peak 20.0 KiB/s", "avg"} {
		if !strings.Contains(v, want) {
			t.Fatalf("view missing %q:\n%s", want, v)
		}
	}
}

func TestDashboard_HandshakeStaleness(t *testing.T) {
	app := NewApp(Deps{StartLoggedIn: true})
	model, _ := app.Update(connStatusMsg{st: vpn.ConnectionStatus{
		State: vpn.StateConnected, Server: "NL#1", LastHandshake: time.Now().Add(-5 * time.Minute),
	}})
	app = model.(App)
	v := app.View().Content
	if !strings.Contains(v, "tunnel stalled") {
		t.Fatalf("view should flag a stale handshake:\n%s", v)
	}
	if !strings.Contains(v, "no handshake for") {
		t.Fatalf("stall should be logged as an event:\n%s", v)
	}
}

func TestDashboard_FlapCountedOnCounterReset(t *testing.T) {
	app := NewApp(Deps{StartLoggedIn: true})
	st := vpn.ConnectionStatus{State: vpn.StateConnected, Server: "NL#1"}
	for _, bytes := range []int64{1000, 2000, 100} { // reset between samples 2 and 3
		st.RxBytes, st.TxBytes = bytes, bytes
		model, _ := app.Update(connStatusMsg{st: st})
		app = model.(App)
	}
	v := app.View().Content
	if !strings.Contains(v, "flaps 1") || !strings.Contains(v, "tunnel flapped") {
		t.Fatalf("view should show flap count and event:\n%s", v)
	}
}

func TestQuit_FromServerListDefersTeardownUntilAfterExit(t *testing.T) {
	disconnected := false
	deps := Deps{
		StartLoggedIn: true,
		Disconnect: func(context.Context) error {
			disconnected = true
			return nil
		},
	}
	app := connectedApp(t, deps)
	model, _ := app.Update(switchServersMsg{})
	app = model.(App)
	_, cmd := app.Update(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
	if cmd == nil {
		t.Fatal("expected quit cmd")
	}
	cmd()
	if disconnected {
		t.Fatal("teardown ran before the terminal could be restored")
	}
	if err := app.DisconnectOnExit(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !disconnected {
		t.Fatal("exit cleanup did not tear down the tunnel")
	}
}
