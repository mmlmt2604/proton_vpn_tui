package tui

import (
	"fmt"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"proton_vpn_tui/internal/profile"
)

func TestApp_PasteImportsMountedUnicodePath(t *testing.T) {
	for _, path := range []string{"/mnt/c/Users/VPN Profiles/日本.conf", "office profile.conf", "o"} {
		t.Run(path, func(t *testing.T) {
			var previewed string
			app := NewApp(Deps{})
			app.screen = screenImport
			app.profileImport.preview = func(value string) tea.Cmd {
				previewed = value
				return fakeCmd()
			}
			var cmd tea.Cmd
			app, cmd = updateApp(t, app, tea.PasteMsg{Content: path})
			if cmd != nil || app.profileImport.openingBrowser {
				t.Fatal("paste activated a shortcut")
			}
			app, cmd = updateApp(t, app, tea.KeyPressMsg{Code: tea.KeyEnter})
			if cmd == nil || previewed != path {
				t.Fatalf("preview received %q, want %q; command=%v", previewed, path, cmd != nil)
			}
		})
	}
}

func TestProfileImport_PasteDoesNotActivateBrowserWhileBusy(t *testing.T) {
	for _, m := range []profileImportModel{{path: "original", busy: true}, {path: "original", openingBrowser: true}} {
		got, cmd := m.Update(tea.PasteMsg{Content: "o"})
		if got.(profileImportModel).path != "original" || cmd != nil {
			t.Fatal("busy import accepted paste or activated a shortcut")
		}
	}
}

func TestApp_LoginUnicodeEditingAndPaste(t *testing.T) {
	var username, password string
	app := NewApp(Deps{})
	app.screen = screenLogin
	app.login.submit = func(u, p string) tea.Cmd {
		username, password = u, p
		return fakeCmd()
	}
	for _, msg := range []tea.Msg{
		tea.KeyPressMsg{Code: '用', Text: "用"},
		tea.PasteMsg{Content: "户🙂"},
		tea.KeyPressMsg{Code: tea.KeyBackspace},
		tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift},
		tea.PasteMsg{Content: "päss密🙂"},
		tea.KeyPressMsg{Code: tea.KeyBackspace},
		tea.KeyPressMsg{Code: tea.KeySpace, Text: " "},
	} {
		app, _ = updateApp(t, app, msg)
	}
	view := ansi.Strip(app.View().Content)
	if !strings.Contains(view, "用户") || !strings.Contains(view, "••••••") || strings.Contains(view, "päss密") {
		t.Fatalf("Unicode login or password masking failed:\n%s", view)
	}
	_, cmd := app.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if cmd == nil || username != "用户" || password != "päss密 " {
		t.Fatalf("submitted %q/%q, command=%v", username, password, cmd != nil)
	}
}

func TestLogin_BusyIgnoresPaste(t *testing.T) {
	m := loginModel{username: "user", password: "secret", busy: true}
	got, cmd := m.Update(tea.PasteMsg{Content: "ignored"})
	if got.(loginModel).username != "user" || got.(loginModel).password != "secret" || cmd != nil {
		t.Fatal("busy login accepted paste")
	}
}

func TestApp_TOTPPasteValidationAndSubmit(t *testing.T) {
	for _, invalid := range []string{"12x345", "１２３４５６", "123\n456", "123456x"} {
		t.Run(invalid, func(t *testing.T) {
			app := NewApp(Deps{})
			app.screen = screenTOTP
			app.totp.code = "7"
			app, cmd := updateApp(t, app, tea.PasteMsg{Content: invalid})
			if app.totp.code != "7" || cmd != nil {
				t.Fatalf("invalid paste partially changed code to %q", app.totp.code)
			}
		})
	}
	var submitted string
	app := NewApp(Deps{})
	app.screen = screenTOTP
	app.totp.submit = func(code string) tea.Cmd {
		submitted = code
		return fakeCmd()
	}
	app, cmd := updateApp(t, app, tea.PasteMsg{Content: "123456789"})
	if cmd != nil {
		t.Fatal("paste submitted code before enter")
	}
	app, _ = updateApp(t, app, tea.KeyPressMsg{Code: tea.KeyBackspace})
	app, _ = updateApp(t, app, tea.KeyPressMsg{Code: '0', Text: "0"})
	app, cmd = updateApp(t, app, tea.KeyPressMsg{Code: tea.KeyEnter})
	if cmd == nil || submitted != "123450" {
		t.Fatalf("submitted %q, command=%v", submitted, cmd != nil)
	}
	app, _ = updateApp(t, app, tea.PasteMsg{Content: "999999"})
	if app.totp.code != "123450" {
		t.Fatal("busy TOTP accepted paste")
	}
}

func TestApp_PasteIsNotNavigationAndKeyReleaseDoesNotType(t *testing.T) {
	app := NewApp(Deps{})
	app.screen = screenAuthMethod
	app, cmd := updateApp(t, app, tea.PasteMsg{Content: "j"})
	if app.auth.index != 0 || cmd != nil {
		t.Fatal("paste navigated the authentication chooser")
	}
	app.screen = screenLogin
	app, cmd = updateApp(t, app, tea.KeyReleaseMsg{Code: 'x', Text: "x"})
	if app.login.username != "" || cmd != nil {
		t.Fatal("key release typed a character")
	}
}

func TestApp_SearchAcceptsPasteAndUnicodeBackspace(t *testing.T) {
	app := NewApp(Deps{})
	app.screen = screenServers
	app.servers.servers = sampleServers()
	app, _ = updateApp(t, app, tea.KeyPressMsg{Code: '/', Text: "/"})
	app, _ = updateApp(t, app, tea.PasteMsg{Content: "Berlin🙂"})
	app, _ = updateApp(t, app, tea.KeyPressMsg{Code: tea.KeyBackspace})
	view := ansi.Strip(app.View().Content)
	if !strings.Contains(view, "DE#1") || !strings.Contains(view, "DE#2") || strings.Contains(view, "US#1") {
		t.Fatalf("pasted query failed to filter servers:\n%s", view)
	}
}

func TestApp_ResizeUpdatesVisibleProfilesAndKeepsAltScreen(t *testing.T) {
	app := NewApp(Deps{})
	app.screen = screenProfiles
	for i := range 20 {
		app.profiles.profiles = append(app.profiles.profiles, profile.Profile{Name: fmt.Sprintf("profile-%02d", i)})
	}
	app, _ = updateApp(t, app, tea.WindowSizeMsg{Width: 100, Height: 40})
	view := app.View()
	if !view.AltScreen || view.DisableBracketedPasteMode || !strings.Contains(view.Content, "profile-19") {
		t.Fatal("expanded view lost profiles, alternate screen, or bracketed paste")
	}
	app, _ = updateApp(t, app, tea.WindowSizeMsg{Width: 70, Height: 16})
	view = app.View()
	if !view.AltScreen || !strings.Contains(view.Content, "profile-00") || strings.Contains(view.Content, "profile-19") {
		t.Fatal("shrinking did not reduce the visible profile list")
	}
	app, _ = updateApp(t, app, tea.WindowSizeMsg{Width: 100, Height: 40})
	if !strings.Contains(app.View().Content, "profile-19") {
		t.Fatal("resize discarded profiles")
	}
}

func TestApp_TinyResizePreservesImportInput(t *testing.T) {
	app := NewApp(Deps{})
	app.screen = screenImport
	app, _ = updateApp(t, app, tea.PasteMsg{Content: "/mnt/c/日本.conf"})
	for _, size := range []tea.WindowSizeMsg{{Width: 1, Height: 1}, {Width: 12, Height: 4}, {Width: 100, Height: 40}} {
		app, _ = updateApp(t, app, size)
		if view := app.View(); !view.AltScreen || view.Content == "" {
			t.Fatalf("invalid view after resize to %+v", size)
		}
	}
	if !strings.Contains(ansi.Strip(app.View().Content), "/mnt/c/日本.conf") {
		t.Fatal("resize discarded imported path")
	}
}
