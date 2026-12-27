package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"proton_vpn_tui/internal/api"
	"proton_vpn_tui/internal/platform"
	"proton_vpn_tui/internal/profile"
	"proton_vpn_tui/internal/vpn"
)

type screen int

const (
	screenLoading screen = iota
	screenAuthMethod
	screenImport
	screenConfirm
	screenProfiles
	screenLogin
	screenTOTP
	screenServers
	screenDashboard
)

type selectionMode int

const (
	selectionAPI selectionMode = iota
	selectionProfiles
)

type App struct {
	screen            screen
	selection         selectionMode
	env               platform.Env
	deps              Deps
	width             int
	height            int
	auth              authMethodModel
	profileImport     profileImportModel
	confirm           profileConfirmModel
	profiles          profileListModel
	login             loginModel
	totp              totpModel
	servers           serverListModel
	dash              dashboardModel
	err               error
	loggedIn          bool
	username          string
	plan              string
	connected         bool
	connectionUnknown bool
	protection        vpn.ProtectionState
	protectionDetail  string
	server            string // connected server name, for the header
	// connectionEpoch identifies the newest connection-affecting operation.
	// Production status/connect/disconnect commands always capture a nonzero
	// epoch; stale generations are ignored when they return out of order.
	connectionEpoch   uint64
	connectionPending bool
	// events is the session event journal shown in the dashboard's log panel.
	events []string
	// stalled remembers that the stale-handshake event fired, so it logs once
	// per stall rather than on every tick.
	stalled bool
}

// eventCap bounds the in-memory event journal; the log panel only ever shows
// the tail, so old entries just age out.
const eventCap = 100

func (a *App) addEvent(text string) {
	a.events = append(a.events, dimStyle.Render(time.Now().Format("15:04:05")+"  ")+text)
	if len(a.events) > eventCap {
		a.events = a.events[len(a.events)-eventCap:]
	}
}

func NewApp(deps Deps) App {
	a := App{
		screen:          screenLoading,
		selection:       selectionAPI,
		deps:            deps,
		loggedIn:        deps.StartLoggedIn,
		username:        deps.Username,
		protection:      vpn.ProtectionStandard,
		connectionEpoch: 1,
	}
	a.profileImport.preview = deps.previewProfileCmd
	a.profileImport.openBrowser = deps.openBrowserCmd
	a.confirm.save = deps.saveProfileCmd
	a.login.submit = deps.loginCmd
	a.totp.submit = deps.totpCmd
	a.dash.checkLeaks = deps.leakCmd
	a.dash.checkIP = func() tea.Cmd { return deps.publicIPCmd(false) }
	return a
}

// Init checks helper status before sampling the pre-tunnel public IP so an
// already-connected or traffic-blocked strict session never triggers an
// unnecessary direct lookup.
func (a App) Init() tea.Cmd {
	if a.deps.Status != nil {
		return tea.Batch(a.deps.loadProfilesCmd(), a.deps.startupStatusCmd(a.connectionEpoch))
	}
	return tea.Batch(a.deps.loadProfilesCmd(), a.deps.publicIPCmd(true))
}

func (a App) View() string {
	w := a.width
	if w <= 0 {
		w = 84
	}
	header := a.headerView(w)
	footer := a.footerView(w)
	body := a.screenView()
	// Center the small auth forms; anchor everything else top-left. With a
	// known height the body pane is stretched so the footer sits at the bottom.
	if a.height > 0 {
		bodyH := a.height - lipgloss.Height(header) - lipgloss.Height(footer) - 2
		if bodyH < 1 {
			bodyH = 1
		}
		pos := lipgloss.Position(lipgloss.Left)
		vpos := lipgloss.Position(lipgloss.Top)
		if a.centeredScreen() {
			pos, vpos = lipgloss.Center, lipgloss.Center
		}
		body = lipgloss.Place(w, bodyH, pos, vpos, body)
	}
	return header + "\n\n" + body + "\n" + footer
}

func (a App) centeredScreen() bool {
	switch a.screen {
	case screenLoading, screenAuthMethod, screenImport, screenConfirm, screenLogin, screenTOTP:
		return true
	default:
		return false
	}
}

// headerView is the always-visible account and connection status bar.
func (a App) headerView(w int) string {
	acct := dimStyle.Render("not logged in")
	if a.selection == selectionProfiles {
		acct = dimStyle.Render("imported WireGuard profiles")
	} else if a.loggedIn {
		s := "logged in"
		if a.username != "" {
			s += " as " + a.username
		}
		if a.plan != "" {
			s += " · plan: " + a.plan
		}
		acct = s
	}
	conn := badStyle.Render("●") + " " + dimStyle.Render("vpn: disconnected")
	if a.connectionUnknown {
		conn = warnStyle.Render("● vpn: state unknown")
	} else if a.connected {
		conn = goodStyle.Render("●") + " " + goodStyle.Render("vpn: connected to "+a.server)
	}
	if badge := a.protectionHeaderBadge(); badge != "" {
		conn = badge + "  " + conn
	}
	left := acct
	gap := w - lipgloss.Width(left) - lipgloss.Width(conn)
	if gap < 2 {
		gap = 2
	}
	rule := borderStyle.Render(strings.Repeat("─", w))
	return left + strings.Repeat(" ", gap) + conn + "\n" + rule
}

// footerView shows any pending error plus the key hints for the active screen.
func (a App) footerView(w int) string {
	var h string
	switch a.screen {
	case screenLoading:
		h = hints("ctrl+c", "quit")
	case screenAuthMethod:
		h = hints("↑/↓ j/k", "choose", "enter", "select", "ctrl+c", "quit")
	case screenImport:
		if a.profileImport.busy || a.profileImport.openingBrowser {
			h = hints("ctrl+c", "quit")
		} else {
			h = hints("o", "open downloads", "enter", "preview", "esc", "back")
		}
	case screenConfirm:
		if a.confirm.busy {
			h = hints("ctrl+c", "quit")
		} else {
			h = hints("enter", "save profile", "esc", "back", "ctrl+c", "quit")
		}
	case screenProfiles:
		if a.connected {
			h = hints("↑/↓ j/k", "move", "enter", "switch", "i", "import", "m", "methods", "esc", "dashboard")
		} else {
			h = hints("↑/↓ j/k", "move", "enter", "connect", "i", "import", "m", "methods", "ctrl+c", "quit")
		}
	case screenLogin:
		h = hints("tab", "switch field", "enter", "sign in", "ctrl+c", "quit")
	case screenTOTP:
		h = hints("0-9", "enter code", "enter", "verify", "ctrl+c", "quit")
	case screenServers:
		if a.servers.searching {
			h = hints("type", "filter", "enter", "apply", "esc", "cancel")
		} else if a.connected {
			h = hints("↑/↓ j/k", "move", "enter", "switch", "/", "search", "m", "methods", "esc", "dashboard")
		} else {
			h = hints("↑/↓ j/k", "move", "enter", "connect", "/", "search", "m", "methods", "ctrl+c", "quit")
		}
	case screenDashboard:
		switchLabel := "switch server"
		if a.selection == selectionProfiles {
			switchLabel = "switch profile"
		}
		if a.protection.IsStrict() {
			h = hints("d", "disconnect (release)", "s", switchLabel, "l", "recheck leaks", "ctrl+c", "quit (keeps protection)")
		} else {
			h = hints("d", "disconnect", "s", switchLabel, "l", "recheck leaks", "ctrl+c", "quit")
		}
	}
	if (a.protection == vpn.ProtectionBlocked || a.protection == vpn.ProtectionUnknown) && a.screen != screenDashboard {
		h = hints("d", "disconnect (release)") + "  " + h
	}
	if a.connectionPending {
		h = hints("wait", "connection operation in progress")
	}
	out := borderStyle.Render(strings.Repeat("─", w)) + "\n" + h
	if a.err != nil {
		out += "\n" + badStyle.Render("✗ error: "+a.err.Error())
	}
	return out
}

func (a App) screenView() string {
	var body string
	switch a.screen {
	case screenLoading:
		body = panel("startup", accentStyle.Render("⟳ loading profiles..."), 40)
	case screenAuthMethod:
		body = a.auth.View()
	case screenImport:
		body = a.profileImport.View()
	case screenConfirm:
		body = a.confirm.View()
	case screenProfiles:
		body = a.profiles.View()
	case screenLogin:
		body = a.login.View()
	case screenTOTP:
		body = a.totp.View()
	case screenServers:
		body = a.servers.View()
	case screenDashboard:
		v := a.dash.View()
		if a.connected && len(a.events) > 0 {
			w := a.width
			if w <= 0 {
				w = 84
			}
			tail := a.events
			if len(tail) > 5 {
				tail = tail[len(tail)-5:]
			}
			v += "\n" + panel("log", strings.Join(tail, "\n"), w)
		}
		body = v
	default:
		return ""
	}
	if banner := a.protectionBannerView(); banner != "" && a.screen != screenDashboard {
		return banner + "\n" + body
	}
	return body
}

func (a App) protectionHeaderBadge() string {
	switch a.protection.Normalized() {
	case vpn.ProtectionArmed:
		return goodStyle.Render("[strict kill switch: armed]")
	case vpn.ProtectionBlocked:
		return warnStyle.Render("[Traffic blocked]")
	case vpn.ProtectionUnknown:
		return badStyle.Render("[Protection unknown]")
	default:
		if a.deps.StrictKillSwitch {
			return accentStyle.Render("[kill switch: strict]")
		}
		return ""
	}
}

func (a App) protectionBannerView() string {
	w := a.width
	if w <= 0 {
		w = 84
	}
	switch a.protection.Normalized() {
	case vpn.ProtectionBlocked:
		msg := warnStyle.Render("■ Traffic blocked") + " — direct IPv4, IPv6, and DNS traffic is blocked."
		if a.protectionDetail != "" {
			msg += "\n" + dimStyle.Render(a.protectionDetail)
		}
		msg += "\n" + dimStyle.Render("select a profile/server to retry, or press d to disconnect and release the kill switch")
		return panel("protection", msg, w)
	case vpn.ProtectionUnknown:
		msg := badStyle.Render("✗ Protection unknown") + " — helper contact or firewall verification failed."
		if a.protectionDetail != "" {
			msg += "\n" + dimStyle.Render(a.protectionDetail)
		}
		msg += "\n" + dimStyle.Render("press d or run `pvpn disconnect` to recover")
		return panel("protection", msg, w)
	default:
		return ""
	}
}

func (a App) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch m := msg.(type) {
	case tea.WindowSizeMsg:
		a.width, a.height = m.Width, m.Height
		a.profiles.width, a.profiles.height = m.Width, m.Height
		a.servers.width, a.servers.height = m.Width, m.Height
		a.dash.width, a.dash.height = m.Width, m.Height
		return a, nil
	case tea.KeyMsg:
		// Quitting must always win, including while an asynchronous connection
		// operation is pending. Otherwise a stalled helper/API call traps the
		// user in the alternate screen with no working escape hatch.
		if m.Type == tea.KeyCtrlC {
			return a, tea.Quit
		}
		if a.connectionPending {
			if m.Type == tea.KeyEsc {
				return a, nil
			}
			switch a.screen {
			case screenServers:
				if m.Type == tea.KeyEnter || (!a.servers.searching && m.String() == "m") {
					return a, nil
				}
			case screenProfiles:
				if m.Type == tea.KeyEnter || m.String() == "m" || m.String() == "i" {
					return a, nil
				}
			case screenDashboard:
				switch m.String() {
				case "d", "q", "s":
					return a, nil
				}
			}
		}
		if m.Type == tea.KeyEsc {
			// While the server list is in search mode, Esc cancels the search
			// rather than quitting the app.
			if a.screen == screenServers && a.servers.searching {
				a.err = nil
				return a.updateScreen(msg)
			}
			// When browsing servers while connected (the switch-endpoint flow),
			// Esc goes back to the dashboard instead of quitting.
			if (a.screen == screenServers || a.screen == screenProfiles) && a.connected {
				a.err = nil
				a.invalidateConnectionOperation()
				a.screen = screenDashboard
				return a, statsTick()
			}
			if a.screen == screenImport || a.screen == screenConfirm {
				a.err = nil
				return a.updateScreen(msg)
			}
			return a, tea.Quit
		}
		if a.screen == screenServers && !a.servers.searching && m.String() == "m" {
			a.err = nil
			a.invalidateConnectionOperation()
			a.screen = screenAuthMethod
			return a, nil
		}
		if (a.protection == vpn.ProtectionBlocked || a.protection == vpn.ProtectionUnknown) &&
			!a.connectionPending && a.deps.Disconnect != nil && m.String() == "d" &&
			(a.screen == screenProfiles || a.screen == screenAuthMethod || (a.screen == screenServers && !a.servers.searching)) {
			a.err = nil
			epoch := nextConnectionEpoch(a.connectionEpoch)
			a.connectionEpoch = epoch
			a.connectionPending = true
			return a, a.deps.disconnectCmd(epoch)
		}
		a.err = nil
		return a.updateScreen(msg)
	case profilesLoadedMsg:
		a.err = nil
		return a.applyStartupPrecedence(m.profiles)
	case chooseImportMsg:
		if a.connectionPending {
			return a, nil
		}
		a.err = nil
		a.selection = selectionProfiles
		if len(a.profiles.profiles) > 0 {
			a.screen = screenProfiles
		} else {
			a.screen = screenImport
		}
	case backToImportMsg:
		if a.connectionPending {
			return a, nil
		}
		a.err = nil
		a.selection = selectionProfiles
		a.screen = screenImport
	case importAnotherMsg:
		if a.connectionPending {
			return a, nil
		}
		a.err = nil
		if a.screen == screenProfiles {
			a.invalidateConnectionOperation()
		}
		a.selection = selectionProfiles
		a.profileImport.path = ""
		a.profileImport.busy = false
		a.profileImport.openingBrowser = false
		a.screen = screenImport
	case chooseMethodMsg:
		if a.connectionPending {
			return a, nil
		}
		a.err = nil
		if a.screen == screenServers || a.screen == screenProfiles {
			a.invalidateConnectionOperation()
		}
		a.screen = screenAuthMethod
	case chooseLegacyLoginMsg:
		if a.connectionPending {
			return a, nil
		}
		a.err = nil
		a.selection = selectionAPI
		if a.loggedIn {
			a.screen = screenServers
			return a, tea.Batch(a.deps.loadServersCmd(), a.deps.loadUserCmd())
		}
		a.screen = screenLogin
	case profilePreviewMsg:
		if a.screen != screenImport || !a.profileImport.busy {
			return a, nil
		}
		model, _ := a.profileImport.Update(msg)
		a.profileImport = model.(profileImportModel)
		a.confirm.profile = m.profile
		a.confirm.busy = false
		a.err = nil
		a.screen = screenConfirm
	case profileSavedMsg:
		if a.screen != screenConfirm || !a.confirm.busy {
			return a, nil
		}
		model, _ := a.confirm.Update(msg)
		a.confirm = model.(profileConfirmModel)
		a.profiles.profiles = append(a.profiles.profiles, m.profile)
		a.profiles.message = "imported " + m.profile.Name
		a.selection = selectionProfiles
		a.err = nil
		a.screen = screenProfiles
	case openBrowserDoneMsg:
		if a.screen == screenImport && a.profileImport.openingBrowser {
			return a.updateScreen(msg)
		}
	case loginDoneMsg:
		a.selection = selectionAPI
		a.username = m.res.Session.Username
		if m.res.NeedTwoFactor {
			a.screen = screenTOTP
		} else {
			a.loggedIn = true
			a.screen = screenServers
			return a, tea.Batch(a.deps.loadServersCmd(), a.deps.loadUserCmd())
		}
	case totpDoneMsg:
		a.selection = selectionAPI
		a.loggedIn = true
		a.screen = screenServers
		return a, tea.Batch(a.deps.loadServersCmd(), a.deps.loadUserCmd())
	case userMsg:
		// Prefer the account's primary email over whatever was typed at login.
		if m.u.Email != "" {
			a.username = m.u.Email
		} else if m.u.Name != "" {
			a.username = m.u.Name
		}
	case serversLoadedMsg:
		a.servers.servers, a.servers.acct = m.servers, m.acct
		a.plan = m.acct.DisplayPlan()
		if a.screen == screenLoading || a.screen == screenLogin || a.screen == screenTOTP || a.screen == screenServers {
			a.selection = selectionAPI
			a.screen = screenServers
		}
	case connStatusMsg:
		return a.handleConnectionStatus(m)
	case operationFailedMsg:
		return a.handleOperationFailure(m)
	case statsTickMsg:
		if a.screen == screenDashboard {
			return a, tea.Batch(a.deps.statusCmd(a.connectionEpoch), a.deps.latencyCmd())
		}
	case latencyMsg:
		model, _ := a.dash.Update(msg)
		a.dash = model.(dashboardModel)
	case leakMsg:
		model, _ := a.dash.Update(msg)
		a.dash = model.(dashboardModel)
		switch {
		case m.err != nil:
			a.addEvent("leak check failed: " + m.err.Error())
		case m.rep.DNSLeak() || m.rep.IPv6Leak:
			a.addEvent(badStyle.Render("leak check: LEAK detected"))
		default:
			a.addEvent("leak check: ok")
		}
	case publicIPMsg:
		model, _ := a.dash.Update(msg)
		a.dash = model.(dashboardModel)
		if !m.real && m.err == nil {
			if a.dash.realIP != "" && m.ip == a.dash.realIP {
				a.addEvent(badStyle.Render("public ip unchanged (" + m.ip + ") — possible leak"))
			} else {
				a.addEvent("public ip now " + m.ip)
			}
		}
	case switchServersMsg:
		if a.connectionPending {
			return a, nil
		}
		a.invalidateConnectionOperation()
		if a.selection == selectionProfiles {
			a.screen = screenProfiles
			a.profiles.message = "select a profile to switch to (esc: back)"
		} else {
			a.screen = screenServers
			a.servers.message = "select a server to switch to (esc: back)"
		}
	case errMsg:
		if !a.acceptsError(m) {
			return a, nil
		}
		if m.op == opAPIConnect || m.op == opProfileConnect || m.op == opDisconnect {
			a.connectionPending = false
		}
		if m.op == opStartupStatus || (m.op == opStatus && (a.protection.IsStrict() || a.deps.StrictKillSwitch)) {
			a.protection = vpn.ProtectionUnknown
			a.protectionDetail = "lost helper contact: " + m.err.Error()
			a.connectionUnknown = true
			a.dash.status.Protection = vpn.ProtectionUnknown
			a.dash.status.ProtectionDetail = a.protectionDetail
		}
		a.err = m.err
		a.addEvent("error: " + m.err.Error())
		if a.screen == screenLoading && m.op == opLoadProfiles {
			return a.applyStartupPrecedence(nil)
		}
		// Let the active screen react too (e.g. clear its busy state).
		return a.updateScreen(msg)
	}
	return a, nil
}

func (a App) acceptsError(msg errMsg) bool {
	if msg.op == opNone {
		return msg.epoch == 0
	}
	if isConnectionOp(msg.op) && (msg.epoch == 0 || msg.epoch != a.connectionEpoch) {
		return false
	}
	switch msg.op {
	case opLogin:
		return a.screen == screenLogin && a.login.busy
	case opTOTP:
		return a.screen == screenTOTP && a.totp.busy
	case opLoadServers:
		return a.screen == screenServers
	case opLoadProfiles:
		return a.screen == screenLoading
	case opProfilePreview:
		return a.screen == screenImport && a.profileImport.busy
	case opProfileSave:
		return a.screen == screenConfirm && a.confirm.busy
	case opBrowserOpen:
		return a.screen == screenImport && a.profileImport.openingBrowser
	case opAPIConnect:
		return a.screen == screenServers
	case opProfileConnect:
		return a.screen == screenProfiles
	case opStartupStatus:
		return true
	case opStatus:
		return a.screen == screenDashboard
	case opDisconnect:
		return a.screen == screenDashboard || a.protection == vpn.ProtectionBlocked || a.protection == vpn.ProtectionUnknown
	default:
		return false
	}
}

func (a App) handleConnectionStatus(msg connStatusMsg) (tea.Model, tea.Cmd) {
	legacy := msg.op == opNone && msg.epoch == 0
	if !legacy && (msg.epoch == 0 || msg.epoch != a.connectionEpoch) {
		return a, nil
	}
	connectResult := false
	switch msg.op {
	case opAPIConnect:
		a.selection = selectionAPI
		connectResult = true
	case opProfileConnect:
		a.selection = selectionProfiles
		connectResult = true
	case opNone:
		// opNone deliberately preserves the legacy direct-message behavior.
		if !legacy {
			return a, nil
		}
	case opStartupStatus, opStatus, opDisconnect:
	default:
		return a, nil
	}
	if connectResult || msg.op == opDisconnect {
		a.connectionPending = false
	}

	a.applyConnectionSnapshot(msg.st)
	if msg.op == opStartupStatus {
		if msg.st.State == vpn.StateConnected {
			a.screen = screenDashboard
			return a, tea.Batch(statsTick(), a.deps.leakCmd(), a.deps.latencyCmd(), a.deps.publicIPCmd(false))
		}
		if !msg.st.Protection.IsStrict() {
			return a, a.deps.publicIPCmd(true)
		}
		return a, nil
	}
	if msg.st.State == vpn.StateDisconnected && a.screen == screenDashboard {
		a.showSelectionList("disconnected")
	}
	if msg.st.State != vpn.StateConnected {
		return a, nil
	}

	showDashboard := msg.op == opNone ||
		(msg.op == opStatus && a.screen == screenDashboard) ||
		(msg.op == opAPIConnect && a.screen == screenServers) ||
		(msg.op == opProfileConnect && a.screen == screenProfiles)
	if !showDashboard {
		return a, nil
	}
	// Run leak and public-IP checks once on arrival at the dashboard (fresh
	// connection or endpoint switch), not on every status tick.
	arriving := a.screen != screenDashboard
	a.screen = screenDashboard
	if arriving || connectResult {
		return a, tea.Batch(statsTick(), a.deps.leakCmd(), a.deps.latencyCmd(), a.deps.publicIPCmd(false))
	}
	// Keep exactly one stats loop alive: each status result schedules the next
	// tick, and ticks stop once the dashboard is left.
	return a, statsTick()
}

func (a App) handleOperationFailure(msg operationFailedMsg) (tea.Model, tea.Cmd) {
	if msg.epoch == 0 || msg.epoch != a.connectionEpoch {
		return a, nil
	}
	switch msg.op {
	case opAPIConnect:
		if a.screen != screenServers {
			return a, nil
		}
	case opProfileConnect:
		if a.screen != screenProfiles {
			return a, nil
		}
	case opDisconnect:
		if a.screen != screenDashboard && a.protection != vpn.ProtectionBlocked && a.protection != vpn.ProtectionUnknown {
			return a, nil
		}
	default:
		return a, nil
	}

	a.connectionPending = false
	a.err = msg.err
	a.addEvent("error: " + msg.err.Error())
	if msg.known {
		a.applyConnectionSnapshot(msg.status)
		if msg.status.State != vpn.StateConnected && a.screen == screenDashboard {
			a.showSelectionList("disconnected")
		}
		return a.clearOperationMessage(msg)
	}

	a.connectionUnknown = true
	a.connected = false
	a.server = ""
	if a.protection.IsStrict() || a.deps.StrictKillSwitch {
		a.protection = vpn.ProtectionUnknown
		a.protectionDetail = "helper unreachable; protection state unknown"
	}
	a.servers.current = ""
	a.profiles.current = ""
	a.servers.message = ""
	a.profiles.message = ""
	a.dash.connected = false
	a.dash.status = vpn.ConnectionStatus{
		State:            vpn.StateError,
		Protection:       a.protection,
		ProtectionDetail: a.protectionDetail,
		Err:              "VPN state unknown",
	}
	if msg.statusErr != nil {
		a.err = fmt.Errorf("%w; VPN state check failed: %v", msg.err, msg.statusErr)
	} else {
		a.err = fmt.Errorf("%w; VPN state could not be verified", msg.err)
	}
	if a.screen == screenDashboard {
		a.showSelectionList("VPN state unknown")
	}
	return a, nil
}

func (a App) clearOperationMessage(msg operationFailedMsg) (tea.Model, tea.Cmd) {
	err := errMsg{err: msg.err, op: msg.op, epoch: msg.epoch}
	var model tea.Model
	switch msg.op {
	case opAPIConnect:
		model, _ = a.servers.Update(err)
		a.servers = model.(serverListModel)
	case opProfileConnect:
		model, _ = a.profiles.Update(err)
		a.profiles = model.(profileListModel)
	}
	return a, nil
}

func (a *App) applyConnectionSnapshot(status vpn.ConnectionStatus) {
	wasConnected := a.connected
	a.connectionUnknown = false
	a.protection = status.Protection.Normalized()
	a.protectionDetail = status.ProtectionDetail
	a.connected = status.State == vpn.StateConnected
	if a.connected {
		a.server = status.Server
	} else {
		a.server = ""
	}
	if a.connected && !wasConnected {
		a.addEvent("connected to " + status.Server + " (" + status.Backend + " backend)")
	}
	if !a.connected && wasConnected {
		a.addEvent("disconnected")
	}
	a.servers.current = a.server
	a.profiles.current = a.server
	prevFlaps := a.dash.flaps
	model, _ := a.dash.Update(connStatusMsg{st: status})
	a.dash = model.(dashboardModel)
	if a.dash.flaps > prevFlaps {
		a.addEvent(warnStyle.Render("tunnel flapped (transfer counters reset)"))
	}
	if a.connected && !status.LastHandshake.IsZero() {
		age := time.Since(status.LastHandshake)
		if age >= handshakeStale && !a.stalled {
			a.stalled = true
			a.addEvent(badStyle.Render("tunnel stalled — no handshake for " + age.Round(time.Second).String()))
		} else if age < handshakeWarn {
			a.stalled = false
		}
	}
}

func isConnectionOp(op asyncOp) bool {
	switch op {
	case opAPIConnect, opProfileConnect, opStartupStatus, opStatus, opDisconnect:
		return true
	default:
		return false
	}
}

func nextConnectionEpoch(current uint64) uint64 {
	next := current + 1
	if next == 0 {
		return 1
	}
	return next
}

func (a *App) invalidateConnectionOperation() {
	a.connectionEpoch = nextConnectionEpoch(a.connectionEpoch)
}

func (a App) applyStartupPrecedence(profiles []profile.Profile) (tea.Model, tea.Cmd) {
	a.profiles.profiles = append([]profile.Profile(nil), profiles...)
	if a.screen == screenDashboard {
		return a, nil
	}
	if len(profiles) > 0 {
		a.selection = selectionProfiles
		a.screen = screenProfiles
		return a, nil
	}
	if a.loggedIn {
		a.selection = selectionAPI
		a.screen = screenServers
		return a, tea.Batch(a.deps.loadServersCmd(), a.deps.loadUserCmd())
	}
	a.selection = selectionAPI
	a.screen = screenAuthMethod
	return a, nil
}

func (a *App) showSelectionList(message string) {
	if a.selection == selectionProfiles {
		a.screen = screenProfiles
		a.profiles.message = message
		return
	}
	a.screen = screenServers
	a.servers.message = message
}

func (a App) updateScreen(msg tea.Msg) (tea.Model, tea.Cmd) {
	var m tea.Model
	var cmd tea.Cmd
	switch a.screen {
	case screenAuthMethod:
		m, cmd = a.auth.Update(msg)
		a.auth = m.(authMethodModel)
	case screenImport:
		m, cmd = a.profileImport.Update(msg)
		a.profileImport = m.(profileImportModel)
	case screenConfirm:
		m, cmd = a.confirm.Update(msg)
		a.confirm = m.(profileConfirmModel)
	case screenProfiles:
		key, isKey := msg.(tea.KeyMsg)
		starting := isKey && key.Type == tea.KeyEnter && !a.connectionPending && a.deps.ConnectProfile != nil
		if isKey && key.Type == tea.KeyEnter && a.connectionPending {
			return a, nil
		}
		epoch := nextConnectionEpoch(a.connectionEpoch)
		if starting {
			a.profiles.connect = func(profile profile.Profile) tea.Cmd {
				return a.deps.connectProfileCmd(profile, epoch)
			}
		}
		m, cmd = a.profiles.Update(msg)
		a.profiles = m.(profileListModel)
		if starting && cmd != nil {
			a.connectionEpoch = epoch
			a.connectionPending = true
		}
	case screenLogin:
		m, cmd = a.login.Update(msg)
		a.login = m.(loginModel)
	case screenTOTP:
		m, cmd = a.totp.Update(msg)
		a.totp = m.(totpModel)
	case screenServers:
		key, isKey := msg.(tea.KeyMsg)
		starting := isKey && key.Type == tea.KeyEnter && !a.connectionPending && a.deps.Connect != nil
		if isKey && key.Type == tea.KeyEnter && a.connectionPending {
			return a, nil
		}
		epoch := nextConnectionEpoch(a.connectionEpoch)
		if starting {
			a.servers.connect = func(server api.LogicalServer) tea.Cmd {
				return a.deps.connectCmd(server, epoch)
			}
		}
		m, cmd = a.servers.Update(msg)
		a.servers = m.(serverListModel)
		if starting && cmd != nil {
			a.connectionEpoch = epoch
			a.connectionPending = true
		}
	case screenDashboard:
		key, isKey := msg.(tea.KeyMsg)
		isDisconnectKey := isKey && (key.String() == "d" || (key.String() == "q" && !a.protection.IsStrict() && !a.deps.StrictKillSwitch))
		starting := isDisconnectKey && !a.connectionPending && a.deps.Disconnect != nil
		epoch := nextConnectionEpoch(a.connectionEpoch)
		if starting {
			a.dash.disconnect = func() tea.Cmd { return a.deps.disconnectCmd(epoch) }
		}
		m, cmd = a.dash.Update(msg)
		a.dash = m.(dashboardModel)
		if starting && cmd != nil {
			a.connectionEpoch = epoch
			a.connectionPending = true
		}
	default:
		return a, nil
	}
	return a, cmd
}

// NeedsDisconnectOnExit reports whether the final model owns a standard tunnel
// that should be torn down after Bubble Tea has restored the terminal. Strict
// kill-switch sessions always stay attached to the helper on exit until
// deliberately released with `d` or `pvpn disconnect`.
func (a App) NeedsDisconnectOnExit() bool {
	if a.protection.IsStrict() {
		return false
	}
	return (a.connected || a.connectionUnknown) && a.deps.Disconnect != nil
}

// DisconnectOnExit performs the best-effort teardown requested by the final
// model. The program runner calls this only after Bubble Tea has left raw mode
// and the alternate screen, so slow cleanup cannot leave the terminal broken.
func (a App) DisconnectOnExit(ctx context.Context) error {
	if !a.NeedsDisconnectOnExit() {
		return nil
	}
	return a.deps.Disconnect(ctx)
}

func fakeCmd() tea.Cmd { return func() tea.Msg { return nil } }

// statsInterval is the dashboard refresh cadence; rate figures derived from
// counter diffs normalize against it.
const statsInterval = 2 * time.Second

func statsTick() tea.Cmd {
	return tea.Tick(statsInterval, func(t time.Time) tea.Msg { return statsTickMsg(t) })
}

var errUnsupported = errors.New("unsupported platform")

func unsupportedWSL1(env platform.Env) bool { return env.Kind == platform.EnvWSL1 }
