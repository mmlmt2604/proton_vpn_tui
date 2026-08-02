package tui

import (
	"context"
	"errors"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"proton_vpn_tui/internal/api"
	"proton_vpn_tui/internal/profile"
	"proton_vpn_tui/internal/vpn"
)

func updateApp(t *testing.T, app App, msg tea.Msg) (App, tea.Cmd) {
	t.Helper()
	model, cmd := app.Update(msg)
	return model.(App), cmd
}

func TestApp_StartupProfilesTakePrecedenceOverAPISession(t *testing.T) {
	p := testImportedProfile("nl-imported")
	serverLoads := 0
	publicIPLoads := 0
	app := NewApp(Deps{
		StartLoggedIn: true,
		Username:      "api-user",
		LoadProfiles: func(context.Context) ([]profile.Profile, error) {
			return []profile.Profile{p}, nil
		},
		LoadServers: func(context.Context) ([]api.LogicalServer, api.VPNAccount, error) {
			serverLoads++
			return nil, api.VPNAccount{}, nil
		},
		PublicIP: func(context.Context) (string, error) {
			publicIPLoads++
			return "198.51.100.10", nil
		},
	})
	if app.screen != screenLoading {
		t.Fatalf("initial screen = %v, want loading", app.screen)
	}

	for _, msg := range collectMsgs(app.Init()) {
		app, _ = updateApp(t, app, msg)
	}
	if app.screen != screenProfiles || app.selection != selectionProfiles {
		t.Fatalf("screen/selection = %v/%v, want profiles/profile mode", app.screen, app.selection)
	}
	if len(app.profiles.profiles) != 1 || app.profiles.profiles[0].Name != p.Name {
		t.Fatalf("profiles = %#v", app.profiles.profiles)
	}
	if serverLoads != 0 {
		t.Fatalf("API servers loaded despite profile precedence: %d", serverLoads)
	}
	if publicIPLoads != 1 {
		t.Fatalf("public IP baseline loads = %d, want 1", publicIPLoads)
	}
	view := app.View()
	if !strings.Contains(view, "imported WireGuard profiles") || strings.Contains(view, "logged in as") {
		t.Fatalf("imported-mode header is misleading:\n%s", view)
	}
}

func TestApp_StartupAPISessionUsedWhenNoProfilesExist(t *testing.T) {
	app := NewApp(Deps{
		StartLoggedIn: true,
		Username:      "api-user",
		LoadProfiles: func(context.Context) ([]profile.Profile, error) {
			return nil, nil
		},
		LoadServers: func(context.Context) ([]api.LogicalServer, api.VPNAccount, error) {
			return []api.LogicalServer{{Name: "NL#1", Status: 1}}, api.VPNAccount{MaxTier: 2}, nil
		},
	})

	for _, msg := range collectMsgs(app.Init()) {
		var cmd tea.Cmd
		app, cmd = updateApp(t, app, msg)
		for _, followup := range collectMsgs(cmd) {
			app, _ = updateApp(t, app, followup)
		}
	}
	if app.screen != screenServers || app.selection != selectionAPI {
		t.Fatalf("screen/selection = %v/%v, want servers/API mode", app.screen, app.selection)
	}
	if len(app.servers.servers) != 1 || app.servers.servers[0].Name != "NL#1" {
		t.Fatalf("servers = %#v", app.servers.servers)
	}
	if view := app.View(); !strings.Contains(view, "logged in as api-user") {
		t.Fatalf("API header = %q", view)
	}
}

func TestApp_StartupWithoutProfilesOrSessionShowsMethodChooser(t *testing.T) {
	app := NewApp(Deps{LoadProfiles: func(context.Context) ([]profile.Profile, error) {
		return nil, nil
	}})
	for _, msg := range collectMsgs(app.Init()) {
		app, _ = updateApp(t, app, msg)
	}
	if app.screen != screenAuthMethod {
		t.Fatalf("screen = %v, want auth method", app.screen)
	}
	for _, want := range []string{"Set up Proton VPN", "Recommended", "Advanced / unofficial"} {
		if view := app.View(); !strings.Contains(view, want) {
			t.Fatalf("chooser missing %q:\n%s", want, view)
		}
	}
}

func TestApp_StartupWithoutProfileDependencyShowsMethodChooser(t *testing.T) {
	app := NewApp(Deps{})
	for _, msg := range collectMsgs(app.Init()) {
		app, _ = updateApp(t, app, msg)
	}
	if app.screen != screenAuthMethod {
		t.Fatalf("screen = %v, want auth method", app.screen)
	}
}

func TestApp_StartupWithoutProfileDependencyUsesAPISession(t *testing.T) {
	app := NewApp(Deps{StartLoggedIn: true, Username: "api-user"})
	for _, msg := range collectMsgs(app.Init()) {
		app, _ = updateApp(t, app, msg)
	}
	if app.screen != screenServers || app.selection != selectionAPI {
		t.Fatalf("screen/selection = %v/%v, want servers/API mode", app.screen, app.selection)
	}
}

func TestApp_StartupProfileLoadErrorFallsBackWithoutStayingBusy(t *testing.T) {
	app := NewApp(Deps{LoadProfiles: func(context.Context) ([]profile.Profile, error) {
		return nil, errors.New("profiles unavailable")
	}})
	for _, msg := range collectMsgs(app.Init()) {
		app, _ = updateApp(t, app, msg)
	}
	if app.screen != screenAuthMethod {
		t.Fatalf("screen = %v, want auth method fallback", app.screen)
	}
	if app.err == nil || !strings.Contains(app.View(), "profiles unavailable") {
		t.Fatalf("profile-load error not surfaced: err=%v view=%q", app.err, app.View())
	}
}

func TestApp_ImportedProfileOnboardingFlow(t *testing.T) {
	p := testImportedProfile("nl-imported")
	var previewPath string
	app := NewApp(Deps{
		PreviewProfile: func(_ context.Context, path string) (profile.Profile, error) {
			previewPath = path
			return p, nil
		},
		SaveProfile: func(_ context.Context, got profile.Profile) (profile.Profile, error) {
			return got, nil
		},
	})
	app, _ = updateApp(t, app, profilesLoadedMsg{})

	app, cmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	app, _ = updateApp(t, app, cmd())
	if app.screen != screenImport || app.selection != selectionProfiles {
		t.Fatalf("screen/selection = %v/%v, want import/profile mode", app.screen, app.selection)
	}

	const path = "/tmp/nl.conf"
	app, _ = updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(path), Paste: true})
	app, cmd = updateApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil || !app.profileImport.busy {
		t.Fatalf("preview cmd=%v busy=%v", cmd != nil, app.profileImport.busy)
	}
	app, _ = updateApp(t, app, cmd())
	if previewPath != path || app.screen != screenConfirm || app.profileImport.busy {
		t.Fatalf("path=%q screen=%v import busy=%v", previewPath, app.screen, app.profileImport.busy)
	}

	app, cmd = updateApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil || !app.confirm.busy {
		t.Fatalf("save cmd=%v busy=%v", cmd != nil, app.confirm.busy)
	}
	app, _ = updateApp(t, app, cmd())
	if app.screen != screenProfiles || app.confirm.busy || len(app.profiles.profiles) != 1 {
		t.Fatalf("screen=%v confirm busy=%v profiles=%d", app.screen, app.confirm.busy, len(app.profiles.profiles))
	}
	if view := app.View(); !strings.Contains(view, "imported WireGuard profiles") || strings.Contains(view, p.Config.PrivateKey) {
		t.Fatalf("profile list header/view unsafe:\n%s", view)
	}
}

func TestApp_LegacyLoginFlowRemainsAvailable(t *testing.T) {
	app := NewApp(Deps{})
	app, _ = updateApp(t, app, profilesLoadedMsg{})
	app, _ = updateApp(t, app, tea.KeyMsg{Type: tea.KeyDown})
	app, cmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	app, _ = updateApp(t, app, cmd())
	if app.screen != screenLogin || app.selection != selectionAPI {
		t.Fatalf("screen/selection = %v/%v, want login/API mode", app.screen, app.selection)
	}
	if view := app.View(); !strings.Contains(view, "Advanced / unofficial") {
		t.Fatalf("legacy login notice missing:\n%s", view)
	}

	app, _ = updateApp(t, app, loginDoneMsg{res: api.LoginResult{NeedTwoFactor: true}})
	if app.screen != screenTOTP {
		t.Fatalf("screen = %v, want TOTP", app.screen)
	}
	app, _ = updateApp(t, app, totpDoneMsg{})
	if app.screen != screenServers || app.selection != selectionAPI {
		t.Fatalf("screen/selection = %v/%v, want servers/API mode", app.screen, app.selection)
	}
}

func TestApp_APIServerListMethodKeyOpensChooser(t *testing.T) {
	app := NewApp(Deps{StartLoggedIn: true, Username: "api-user"})
	app, _ = updateApp(t, app, profilesLoadedMsg{})
	app, _ = updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("m")})
	if app.screen != screenAuthMethod {
		t.Fatalf("screen = %v, want auth method", app.screen)
	}
	if !app.loggedIn || app.username != "api-user" {
		t.Fatalf("API session changed: loggedIn=%v username=%q", app.loggedIn, app.username)
	}
}

func TestApp_StaleConnectAndStatusErrorsDoNotClearProfilePreview(t *testing.T) {
	deps := Deps{
		PreviewProfile: func(context.Context, string) (profile.Profile, error) {
			return profile.Profile{}, nil
		},
		Connect: func(context.Context, api.LogicalServer) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{}, errors.New("stale connect error")
		},
		Status: func(context.Context) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{}, errors.New("stale status error")
		},
	}
	app := NewApp(deps)
	app, _ = updateApp(t, app, profilesLoadedMsg{})
	app, cmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	app, _ = updateApp(t, app, cmd())
	app, _ = updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("/tmp/nl.conf"), Paste: true})
	app, previewCmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	if previewCmd == nil || !app.profileImport.busy {
		t.Fatalf("preview cmd=%v busy=%v", previewCmd != nil, app.profileImport.busy)
	}

	for _, stale := range []tea.Msg{
		deps.connectCmd(api.LogicalServer{Name: "NL#1"}, app.connectionEpoch)(),
		deps.statusCmd(app.connectionEpoch)(),
	} {
		app, _ = updateApp(t, app, stale)
		if !app.profileImport.busy || app.err != nil {
			t.Fatalf("stale %T changed preview: busy=%v err=%v", stale, app.profileImport.busy, app.err)
		}
	}
}

func TestApp_StaleProfileOperationErrorsDoNotClearActiveImportOperation(t *testing.T) {
	deps := Deps{
		PreviewProfile: func(context.Context, string) (profile.Profile, error) {
			return profile.Profile{}, errors.New("preview failed")
		},
		OpenBrowser: func(context.Context, string) error {
			return errors.New("browser failed")
		},
	}
	app := NewApp(deps)
	app, _ = updateApp(t, app, profilesLoadedMsg{})
	app, cmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	app, _ = updateApp(t, app, cmd())
	app, _ = updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("/tmp/nl.conf"), Paste: true})
	app, previewCmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	if previewCmd == nil || !app.profileImport.busy {
		t.Fatalf("preview cmd=%v busy=%v", previewCmd != nil, app.profileImport.busy)
	}

	app, _ = updateApp(t, app, deps.openBrowserCmd()())
	if !app.profileImport.busy || app.err != nil {
		t.Fatalf("browser error changed preview: busy=%v err=%v", app.profileImport.busy, app.err)
	}

	app.profileImport.busy = false
	app.profileImport.path = ""
	app, browserCmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("o")})
	if browserCmd == nil || !app.profileImport.openingBrowser {
		t.Fatalf("browser cmd=%v opening=%v", browserCmd != nil, app.profileImport.openingBrowser)
	}
	app, _ = updateApp(t, app, deps.previewProfileCmd("/tmp/stale.conf")())
	if !app.profileImport.openingBrowser || app.err != nil {
		t.Fatalf("preview error changed browser: opening=%v err=%v", app.profileImport.openingBrowser, app.err)
	}
}

func TestApp_BusyImportAndConfirmationFootersDoNotAdvertiseEscape(t *testing.T) {
	app := NewApp(Deps{})
	app.screen = screenImport
	app.profileImport.busy = true
	if footer := app.footerView(84); strings.Contains(footer, "esc") {
		t.Fatalf("busy import footer advertises ignored Esc: %q", footer)
	}

	app.screen = screenConfirm
	app.confirm.busy = true
	if footer := app.footerView(84); strings.Contains(footer, "esc") {
		t.Fatalf("busy confirmation footer advertises ignored Esc: %q", footer)
	}
}

func TestApp_ConfirmationEscapeReturnsToImportWithRetainedPath(t *testing.T) {
	existing := testImportedProfile("existing")
	preview := testImportedProfile("preview")
	app := NewApp(Deps{PreviewProfile: func(context.Context, string) (profile.Profile, error) {
		return preview, nil
	}})
	app, _ = updateApp(t, app, profilesLoadedMsg{profiles: []profile.Profile{existing}})
	app, importCmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("i")})
	app, _ = updateApp(t, app, importCmd())

	const path = "/tmp/another.conf"
	app, _ = updateApp(t, app, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(path), Paste: true})
	app, previewCmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	app, _ = updateApp(t, app, previewCmd())
	if app.screen != screenConfirm {
		t.Fatalf("screen = %v, want confirmation", app.screen)
	}

	app, backCmd := updateApp(t, app, tea.KeyMsg{Type: tea.KeyEsc})
	if backCmd == nil {
		t.Fatal("confirmation Esc returned nil command")
	}
	app, _ = updateApp(t, app, backCmd())
	if app.screen != screenImport || app.profileImport.path != path {
		t.Fatalf("screen/path = %v/%q, want import/%q", app.screen, app.profileImport.path, path)
	}
}

func TestAppTransitionsLoginToTOTPToServersToDashboard(t *testing.T) {
	app := NewApp(Deps{})
	model, _ := app.Update(loginDoneMsg{res: api.LoginResult{NeedTwoFactor: true}})
	app = model.(App)
	if app.screen != screenTOTP {
		t.Fatalf("screen = %v", app.screen)
	}
	model, _ = app.Update(totpDoneMsg{})
	app = model.(App)
	if app.screen != screenServers {
		t.Fatalf("screen = %v", app.screen)
	}
	model, _ = app.Update(connStatusMsg{st: vpn.ConnectionStatus{State: vpn.StateConnected}})
	app = model.(App)
	if app.screen != screenDashboard {
		t.Fatalf("screen = %v", app.screen)
	}
}

func TestApp_CtrlCQuits(t *testing.T) {
	app := NewApp(Deps{})
	_, cmd := app.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd == nil {
		t.Fatal("expected quit cmd")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatalf("cmd() = %T, want tea.QuitMsg", cmd())
	}
}

func TestApp_CtrlCQuitsBeforeDisconnectingOnDashboard(t *testing.T) {
	disconnected := false
	app := NewApp(Deps{
		Disconnect: func(context.Context) error {
			disconnected = true
			return nil
		},
	})
	// Reach the dashboard by simulating a successful connection.
	model, _ := app.Update(connStatusMsg{st: vpn.ConnectionStatus{State: vpn.StateConnected}})
	app = model.(App)
	if app.screen != screenDashboard {
		t.Fatalf("screen = %v, want dashboard", app.screen)
	}

	_, cmd := app.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd == nil {
		t.Fatal("expected quit cmd")
	}
	msg := cmd()
	if disconnected {
		t.Fatal("Disconnect ran before Bubble Tea could restore the terminal")
	}
	if _, ok := msg.(tea.QuitMsg); !ok {
		t.Fatalf("cmd() = %T, want tea.QuitMsg", msg)
	}
	if !app.NeedsDisconnectOnExit() {
		t.Fatal("connected final model did not request exit cleanup")
	}
	if err := app.DisconnectOnExit(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !disconnected {
		t.Fatal("DisconnectOnExit did not tear down the tunnel")
	}
}

func TestApp_DelegatesKeysToActiveScreen(t *testing.T) {
	app := NewApp(Deps{})
	model, _ := app.Update(loginDoneMsg{res: api.LoginResult{NeedTwoFactor: true}})
	app = model.(App)
	model, _ = app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("4")})
	app = model.(App)
	if app.totp.code != "4" {
		t.Fatalf("totp.code = %q", app.totp.code)
	}
}

func TestApp_ViewShowsActiveScreen(t *testing.T) {
	app := NewApp(Deps{})
	if v := app.View(); !strings.Contains(v, "loading profiles") {
		t.Fatalf("loading view = %q", v)
	}
	model, _ := app.Update(chooseLegacyLoginMsg{})
	app = model.(App)
	if v := app.View(); !strings.Contains(v, "login") {
		t.Fatalf("login view = %q", v)
	}
}

func TestAppErrorPath(t *testing.T) {
	app := NewApp(Deps{})
	model, _ := app.Update(errMsg{err: errors.New("boom")})
	app = model.(App)
	if app.err == nil {
		t.Fatal("expected err")
	}
}

func TestLogin_TypingFillsFields(t *testing.T) {
	var m tea.Model = loginModel{}
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("ab")})
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyTab})
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("pw")})
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	lm := m.(loginModel)
	if lm.username != "ab" || lm.password != "p" {
		t.Fatalf("username=%q password=%q", lm.username, lm.password)
	}
	if v := lm.View(); strings.Contains(v, "p") && strings.Contains(v, "Password: p") {
		t.Fatalf("password not masked: %q", v)
	}
}

func TestApp_LoginSuccessLoadsServers(t *testing.T) {
	deps := Deps{LoadServers: func(context.Context) ([]api.LogicalServer, api.VPNAccount, error) {
		return []api.LogicalServer{{Name: "NL#1", ExitCountry: "NL"}}, api.VPNAccount{MaxTier: 2}, nil
	}}
	app := NewApp(deps)
	model, cmd := app.Update(loginDoneMsg{res: api.LoginResult{}})
	app = model.(App)
	if app.screen != screenServers {
		t.Fatalf("screen = %v", app.screen)
	}
	if cmd == nil {
		t.Fatal("expected load servers cmd")
	}
	// Login now batches server and account-identity loads; run each sub-command.
	batch, ok := cmd().(tea.BatchMsg)
	if !ok {
		t.Fatalf("expected batch cmd, got %T", cmd())
	}
	for _, c := range batch {
		model, _ = app.Update(c())
		app = model.(App)
	}
	if len(app.servers.servers) != 1 || app.servers.acct.MaxTier != 2 {
		t.Fatalf("servers = %+v acct = %+v", app.servers.servers, app.servers.acct)
	}
	if v := app.View(); !strings.Contains(v, "NL#1") {
		t.Fatalf("view = %q", v)
	}
}

func TestServerList_Navigation(t *testing.T) {
	m := serverListModel{servers: []api.LogicalServer{{Name: "a"}, {Name: "b"}}}
	got, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
	if got.(serverListModel).index != 1 {
		t.Fatalf("index = %d", got.(serverListModel).index)
	}
	got, _ = got.(serverListModel).Update(tea.KeyMsg{Type: tea.KeyDown})
	if got.(serverListModel).index != 1 {
		t.Fatalf("index clamped = %d", got.(serverListModel).index)
	}
}

func TestLogin_SubmitEmitsCmd(t *testing.T) {
	m := loginModel{username: "u", password: "p"}
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("expected cmd")
	}
}

func TestLogin_ShowsAPIError(t *testing.T) {
	m := loginModel{}
	got, _ := m.Update(errMsg{err: errors.New("bad password")})
	if got.(loginModel).err == nil {
		t.Fatal("expected err")
	}
}

func TestTOTP_RejectsNonDigits(t *testing.T) {
	m := totpModel{}
	got, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("a")})
	if got.(totpModel).code != "" {
		t.Fatal("accepted non-digit")
	}
}

func TestServerList_TierLockBlocksConnect(t *testing.T) {
	m := serverListModel{acct: api.VPNAccount{MaxTier: 0}, servers: []api.LogicalServer{{Name: "plus", Tier: 2}}}
	got, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd != nil {
		t.Fatal("tier locked server emitted command")
	}
	if got.(serverListModel).message == "" {
		t.Fatal("missing lock message")
	}
}

func TestServerList_FilterByCountry(t *testing.T) {
	m := serverListModel{servers: []api.LogicalServer{{Name: "nl", ExitCountry: "NL"}, {Name: "us", ExitCountry: "US"}}}
	m.country = "NL"
	if got := m.filtered(); len(got) != 1 || got[0].Name != "nl" {
		t.Fatalf("got %#v", got)
	}
}

func TestDashboard_RatesComputedFromDeltas(t *testing.T) {
	m := dashboardModel{}
	got, _ := m.Update(connStatusMsg{st: vpn.ConnectionStatus{RxBytes: 100, TxBytes: 50}})
	got, _ = got.(dashboardModel).Update(connStatusMsg{st: vpn.ConnectionStatus{RxBytes: 160, TxBytes: 80}})
	d := got.(dashboardModel)
	// Counter deltas (60/30 bytes) span one 2s stats tick, so per-second rates
	// are half that.
	if d.rxRate != 30 || d.txRate != 15 {
		t.Fatalf("rates = %d/%d", d.rxRate, d.txRate)
	}
}

func TestQuit_DisconnectsFirst(t *testing.T) {
	m := dashboardModel{connected: true}
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	if cmd == nil {
		t.Fatal("expected disconnect cmd")
	}
}
