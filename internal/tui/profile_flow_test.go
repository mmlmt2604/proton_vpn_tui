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

func TestAuthMethod_DefaultsToRecommendedImport(t *testing.T) {
	m := authMethodModel{}
	view := m.View()
	if m.index != 0 {
		t.Fatalf("index = %d, want recommended import at 0", m.index)
	}
	for _, want := range []string{"Import WireGuard profile", "Recommended", "Sign in with Proton Account", "Advanced / unofficial"} {
		if !strings.Contains(view, want) {
			t.Fatalf("view missing %q:\n%s", want, view)
		}
	}
}

func TestAuthMethod_NavigatesAndEmitsSelectionMessages(t *testing.T) {
	m := authMethodModel{}
	model, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m = model.(authMethodModel)
	if m.index != 1 {
		t.Fatalf("index = %d, want 1", m.index)
	}
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("legacy selection returned nil command")
	}
	if _, ok := cmd().(chooseLegacyLoginMsg); !ok {
		t.Fatalf("legacy command emitted %T", cmd())
	}

	model, _ = m.Update(tea.KeyMsg{Type: tea.KeyUp})
	m = model.(authMethodModel)
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if _, ok := cmd().(chooseImportMsg); !ok {
		t.Fatalf("import command emitted %T", cmd())
	}
}

func TestProfileImport_ShowsGuidanceAndOpensBrowser(t *testing.T) {
	opened := 0
	m := profileImportModel{openBrowser: func() tea.Cmd {
		return func() tea.Msg {
			opened++
			return openBrowserDoneMsg{}
		}
	}}
	view := m.View()
	for _, want := range []string{"generate a WireGuard configuration", ProtonDownloadsURL} {
		if !strings.Contains(view, want) {
			t.Fatalf("view missing %q:\n%s", want, view)
		}
	}

	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("o")})
	if cmd == nil {
		t.Fatal("o returned nil command")
	}
	if _, ok := cmd().(openBrowserDoneMsg); !ok {
		t.Fatalf("browser command emitted %T", cmd())
	}
	if opened != 1 {
		t.Fatalf("browser calls = %d, want 1", opened)
	}
}

func TestProfileImport_EditsSubmitsAndRetainsPathAfterError(t *testing.T) {
	var previewed string
	m := profileImportModel{preview: func(path string) tea.Cmd {
		return func() tea.Msg {
			previewed = path
			return errMsg{err: errors.New("invalid profile")}
		}
	}}

	model, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("/tmp/profile.conf"), Paste: true})
	m = model.(profileImportModel)
	model, _ = m.Update(tea.KeyMsg{Type: tea.KeySpace})
	m = model.(profileImportModel)
	model, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("copy")})
	m = model.(profileImportModel)
	model, _ = m.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	m = model.(profileImportModel)
	wantPath := "/tmp/profile.conf cop"
	if m.path != wantPath {
		t.Fatalf("path = %q, want %q", m.path, wantPath)
	}

	model, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(profileImportModel)
	if !m.busy || cmd == nil {
		t.Fatalf("after submit busy=%v cmd=%v", m.busy, cmd != nil)
	}
	// Busy path entry ignores edits until the preview result arrives.
	model, _ = m.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	m = model.(profileImportModel)
	if m.path != wantPath {
		t.Fatalf("busy edit changed path to %q", m.path)
	}

	msg := cmd()
	if previewed != wantPath {
		t.Fatalf("previewed = %q, want %q", previewed, wantPath)
	}
	model, _ = m.Update(msg)
	m = model.(profileImportModel)
	if m.busy || m.path != wantPath {
		t.Fatalf("after error busy=%v path=%q", m.busy, m.path)
	}
}

func TestProfileImport_EscapeChoosesMethod(t *testing.T) {
	m := profileImportModel{path: "/tmp/profile.conf"}
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if cmd == nil {
		t.Fatal("escape returned nil command")
	}
	if _, ok := cmd().(chooseMethodMsg); !ok {
		t.Fatalf("escape command emitted %T", cmd())
	}
}

func TestProfileImport_TypesPathContainingORuneByRune(t *testing.T) {
	opened := 0
	m := profileImportModel{openBrowser: func() tea.Cmd {
		opened++
		return func() tea.Msg { return openBrowserDoneMsg{} }
	}}
	const want = "/home/mike/proton.conf"
	var model tea.Model = m
	for _, r := range want {
		model, _ = model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	got := model.(profileImportModel)
	if got.path != want {
		t.Fatalf("path = %q, want %q", got.path, want)
	}
	if opened != 0 {
		t.Fatalf("browser command constructed %d times while typing path", opened)
	}
	if !strings.Contains(got.View(), "type ./ first") {
		t.Fatalf("view missing o-leading path guidance:\n%s", got.View())
	}
}

func TestProfileImport_BrowserOperationBlocksPreviewUntilErrorReturns(t *testing.T) {
	previewCommands := 0
	m := profileImportModel{
		openBrowser: func() tea.Cmd {
			return func() tea.Msg { return errMsg{err: errors.New("browser failed")} }
		},
		preview: func(string) tea.Cmd {
			previewCommands++
			return func() tea.Msg { return profilePreviewMsg{} }
		},
	}

	model, browserCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("o")})
	m = model.(profileImportModel)
	if browserCmd == nil || !m.openingBrowser || m.busy {
		t.Fatalf("after o cmd=%v openingBrowser=%v busy=%v", browserCmd != nil, m.openingBrowser, m.busy)
	}

	// A delayed, unrelated preview success cannot clear the active browser
	// operation, and input/Enter cannot launch preview while it is pending.
	model, _ = m.Update(profilePreviewMsg{profile: testImportedProfile("stale")})
	m = model.(profileImportModel)
	if !m.openingBrowser {
		t.Fatal("preview success cleared active browser operation")
	}
	model, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("/tmp/nl.conf"), Paste: true})
	m = model.(profileImportModel)
	model, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(profileImportModel)
	if m.path != "" || previewCommands != 0 || !m.openingBrowser {
		t.Fatalf("overlap allowed: path=%q previews=%d openingBrowser=%v", m.path, previewCommands, m.openingBrowser)
	}

	model, _ = m.Update(browserCmd())
	m = model.(profileImportModel)
	if m.openingBrowser || m.busy {
		t.Fatalf("browser error did not restore idle state: openingBrowser=%v busy=%v", m.openingBrowser, m.busy)
	}

	// Normal editing and preview submission resume after the browser result.
	model, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("/tmp/nl.conf"), Paste: true})
	m = model.(profileImportModel)
	model, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(profileImportModel)
	if !m.busy || m.openingBrowser || previewCommands != 1 {
		t.Fatalf("preview did not resume: busy=%v openingBrowser=%v previews=%d", m.busy, m.openingBrowser, previewCommands)
	}
	model, _ = m.Update(openBrowserDoneMsg{})
	m = model.(profileImportModel)
	if !m.busy {
		t.Fatal("browser success cleared active preview operation")
	}
}

func testImportedProfile(name string) profile.Profile {
	return profile.Profile{
		Name: name,
		Config: vpn.WireGuardConfig{
			PrivateKey:    "PRIVATE-KEY-MUST-NOT-RENDER",
			Addresses:     []string{"10.2.0.2/32", "2a07:b944::2/128"},
			DNS:           []string{"10.2.0.1", "2a07:b944::1"},
			AllowedIPs:    []string{"0.0.0.0/0", "2001:db8::/32"},
			Endpoint:      "203.0.113.10:51820",
			MTU:           1420,
			ServerName:    "invented-server-name",
			ExitCity:      "invented-city",
			ExitCountry:   "invented-country",
			ServerLoad:    73,
			PeerPublicKey: "public-key-not-needed-in-preview",
		},
	}
}

func TestProfileConfirm_ViewShowsMetadataRoutesAndNoPrivateKey(t *testing.T) {
	p := testImportedProfile("nl-free")
	m := profileConfirmModel{profile: p}
	view := m.View()
	for _, want := range []string{
		"nl-free",
		"203.0.113.10:51820",
		"10.2.0.2/32",
		"2a07:b944::2/128",
		"10.2.0.1",
		"2a07:b944::1",
		"0.0.0.0/0",
		"2001:db8::/32",
		"1420",
		"IPv4 default route",
		"yes",
		"IPv6 default route",
		"no",
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("view missing %q:\n%s", want, view)
		}
	}
	for _, secret := range []string{p.Config.PrivateKey, "PrivateKey"} {
		if strings.Contains(view, secret) {
			t.Fatalf("confirmation leaked %q:\n%s", secret, view)
		}
	}
}

func TestProfileConfirm_ViewDoesNotTruncateAnyNetworkEntry(t *testing.T) {
	p := testImportedProfile("many-networks")
	p.Config.Addresses = []string{"10.2.0.2/32", "2a07:b944::2/128", "192.0.2.2/32"}
	p.Config.DNS = []string{"10.2.0.1", "2a07:b944::1", "192.0.2.53"}
	p.Config.AllowedIPs = []string{
		"0.0.0.0/0",
		"::/0",
		"192.0.2.0/24",
		"2001:db8:1111:2222:3333:4444:5555:0/112",
	}
	view := (profileConfirmModel{profile: p}).View()
	for _, values := range [][]string{p.Config.Addresses, p.Config.DNS, p.Config.AllowedIPs} {
		for _, want := range values {
			if !strings.Contains(view, want) {
				t.Fatalf("view truncated %q:\n%s", want, view)
			}
		}
	}
}

func TestProfileConfirm_SaveFailureRetainsPreviewForRetry(t *testing.T) {
	p := testImportedProfile("nl-free")
	calls := 0
	m := profileConfirmModel{profile: p, save: func(got profile.Profile) tea.Cmd {
		return func() tea.Msg {
			calls++
			if got.Name != p.Name {
				t.Fatalf("saved profile = %q, want %q", got.Name, p.Name)
			}
			return errMsg{err: errors.New("save failed")}
		}
	}}

	model, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(profileConfirmModel)
	if !m.busy || cmd == nil {
		t.Fatalf("after enter busy=%v cmd=%v", m.busy, cmd != nil)
	}
	model, _ = m.Update(cmd())
	m = model.(profileConfirmModel)
	if m.busy || m.profile.Name != p.Name || calls != 1 {
		t.Fatalf("after failure busy=%v profile=%q calls=%d", m.busy, m.profile.Name, calls)
	}

	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("retry returned nil command")
	}
}

func TestProfileConfirm_EscapeReturnsToImport(t *testing.T) {
	m := profileConfirmModel{profile: testImportedProfile("nl-free")}
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if cmd == nil {
		t.Fatal("escape returned nil command")
	}
	if _, ok := cmd().(backToImportMsg); !ok {
		t.Fatalf("escape command emitted %T", cmd())
	}
}

func TestProfileList_SortsNavigatesConnectsAndMarksCurrent(t *testing.T) {
	a := testImportedProfile("a-profile")
	a.Config.Endpoint = "a.example:51820"
	b := testImportedProfile("b-profile")
	b.Config.Endpoint = "b.example:51820"
	var connected profile.Profile
	m := profileListModel{
		profiles: []profile.Profile{b, a},
		current:  "a-profile",
		connect: func(p profile.Profile) tea.Cmd {
			return func() tea.Msg {
				connected = p
				return connStatusMsg{st: vpn.ConnectionStatus{State: vpn.StateConnected, Server: p.Name}}
			}
		},
	}
	view := m.View()
	if strings.Index(view, "a-profile") > strings.Index(view, "b-profile") {
		t.Fatalf("profiles not sorted by name:\n%s", view)
	}
	if !strings.Contains(view, "a.example:51820") || !strings.Contains(view, "[connected]") {
		t.Fatalf("view missing endpoint/current marker:\n%s", view)
	}
	for _, forbidden := range []string{a.Config.PrivateKey, a.Config.ExitCity, a.Config.ExitCountry, "73%"} {
		if strings.Contains(view, forbidden) {
			t.Fatalf("profile list rendered unsupported metadata %q:\n%s", forbidden, view)
		}
	}

	model, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m = model.(profileListModel)
	if m.index != 1 {
		t.Fatalf("index = %d, want 1", m.index)
	}
	model, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(profileListModel)
	if cmd == nil || m.message != "connecting to b-profile..." {
		t.Fatalf("connect cmd=%v message=%q", cmd != nil, m.message)
	}
	cmd()
	if connected.Name != "b-profile" {
		t.Fatalf("connected profile = %q, want b-profile", connected.Name)
	}
}

func TestProfileList_ImportAndMethodKeysEmitMessages(t *testing.T) {
	m := profileListModel{profiles: []profile.Profile{testImportedProfile("nl-free")}}
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("i")})
	if cmd == nil {
		t.Fatal("i returned nil command")
	}
	if _, ok := cmd().(importAnotherMsg); !ok {
		t.Fatalf("i command emitted %T", cmd())
	}
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("m")})
	if cmd == nil {
		t.Fatal("m returned nil command")
	}
	if _, ok := cmd().(chooseMethodMsg); !ok {
		t.Fatalf("m command emitted %T", cmd())
	}
}

func TestProfileList_ConnectErrorClearsMessageAndRetainsProfiles(t *testing.T) {
	p := testImportedProfile("nl-free")
	m := profileListModel{
		profiles: []profile.Profile{p},
		connect: func(profile.Profile) tea.Cmd {
			return func() tea.Msg { return errMsg{err: errors.New("connect failed")} }
		},
	}
	model, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(profileListModel)
	model, _ = m.Update(cmd())
	m = model.(profileListModel)
	if m.message != "" || len(m.profiles) != 1 {
		t.Fatalf("message=%q profiles=%d", m.message, len(m.profiles))
	}
}

func TestDeps_ProfileCommandSuccessMessages(t *testing.T) {
	p := testImportedProfile("nl-free")
	deps := Deps{
		LoadProfiles: func(context.Context) ([]profile.Profile, error) {
			return []profile.Profile{p}, nil
		},
		PreviewProfile: func(_ context.Context, path string) (profile.Profile, error) {
			if path != "/tmp/nl.conf" {
				t.Fatalf("preview path = %q", path)
			}
			return p, nil
		},
		SaveProfile: func(_ context.Context, got profile.Profile) (profile.Profile, error) {
			got.Name += "-saved"
			return got, nil
		},
		ConnectProfile: func(_ context.Context, got profile.Profile) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{State: vpn.StateConnected, Server: got.Name}, nil
		},
		OpenBrowser: func(_ context.Context, url string) error {
			if url != ProtonDownloadsURL {
				t.Fatalf("browser URL = %q", url)
			}
			return nil
		},
	}

	loaded, ok := deps.loadProfilesCmd()().(profilesLoadedMsg)
	if !ok || len(loaded.profiles) != 1 || loaded.profiles[0].Name != p.Name {
		t.Fatalf("load message = %#v", loaded)
	}
	previewed, ok := deps.previewProfileCmd("/tmp/nl.conf")().(profilePreviewMsg)
	if !ok || previewed.profile.Name != p.Name {
		t.Fatalf("preview message = %#v", previewed)
	}
	saved, ok := deps.saveProfileCmd(p)().(profileSavedMsg)
	if !ok || saved.profile.Name != "nl-free-saved" {
		t.Fatalf("save message = %#v", saved)
	}
	connected, ok := deps.connectProfileCmd(p, 1)().(connStatusMsg)
	if !ok || connected.st.Server != p.Name {
		t.Fatalf("connect message = %#v", connected)
	}
	if _, ok := deps.openBrowserCmd()().(openBrowserDoneMsg); !ok {
		t.Fatalf("browser message = %T", deps.openBrowserCmd()())
	}
}

func TestDeps_ProfileCommandErrorsUseTypedMessages(t *testing.T) {
	wantErr := errors.New("operation failed")
	deps := Deps{
		LoadProfiles: func(context.Context) ([]profile.Profile, error) {
			return nil, wantErr
		},
		PreviewProfile: func(context.Context, string) (profile.Profile, error) {
			return profile.Profile{}, wantErr
		},
		SaveProfile: func(context.Context, profile.Profile) (profile.Profile, error) {
			return profile.Profile{}, wantErr
		},
		ConnectProfile: func(context.Context, profile.Profile) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{}, wantErr
		},
		OpenBrowser: func(context.Context, string) error { return wantErr },
	}
	commands := []tea.Cmd{
		deps.loadProfilesCmd(),
		deps.previewProfileCmd("/tmp/nl.conf"),
		deps.saveProfileCmd(testImportedProfile("nl-free")),
		deps.openBrowserCmd(),
	}
	for i, cmd := range commands {
		msg, ok := cmd().(errMsg)
		if !ok || !errors.Is(msg.err, wantErr) {
			t.Fatalf("command %d message = %#v", i, msg)
		}
	}
	failed, ok := deps.connectProfileCmd(testImportedProfile("nl-free"), 1)().(operationFailedMsg)
	if !ok || !errors.Is(failed.err, wantErr) || failed.known || failed.op != opProfileConnect || failed.epoch != 1 {
		t.Fatalf("connect failure message = %#v", failed)
	}
}

func TestDeps_ProfileNilCallbacksStayTestable(t *testing.T) {
	deps := Deps{}
	msg, ok := deps.loadProfilesCmd()().(profilesLoadedMsg)
	if !ok || len(msg.profiles) != 0 {
		t.Fatalf("nil load-profiles callback emitted %#v, want empty profiles", msg)
	}
	for i, cmd := range []tea.Cmd{
		deps.previewProfileCmd("/tmp/nl.conf"),
		deps.saveProfileCmd(testImportedProfile("nl-free")),
		deps.connectProfileCmd(testImportedProfile("nl-free"), 1),
		deps.openBrowserCmd(),
	} {
		if cmd == nil {
			t.Fatalf("nil callback command %d is nil", i)
		}
		if msg := cmd(); msg != nil {
			t.Fatalf("nil callback command %d emitted %T", i, msg)
		}
	}
}

func TestLogin_ViewLabelsLegacyIntegration(t *testing.T) {
	view := (loginModel{}).View()
	if !strings.Contains(view, "Advanced / unofficial") {
		t.Fatalf("login view missing legacy integration notice:\n%s", view)
	}
}
