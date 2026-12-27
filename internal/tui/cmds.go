package tui

import (
	"context"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"proton_vpn_tui/internal/api"
	"proton_vpn_tui/internal/diag"
	"proton_vpn_tui/internal/profile"
	"proton_vpn_tui/internal/vpn"
)

const asyncOperationTimeout = 30 * time.Second

func (d Deps) operationContext() (context.Context, context.CancelFunc) {
	base := d.OperationContext
	if base == nil {
		base = context.Background()
	}
	return context.WithTimeout(base, asyncOperationTimeout)
}

// Deps are the side-effecting operations the TUI depends on. Command
// constructors fall back to fakeCmd when a dependency is absent so models
// stay testable in isolation.
type Deps struct {
	// OperationContext is canceled by the program runner when the TUI exits,
	// allowing an in-flight connect or disconnect to stop with the UI.
	OperationContext context.Context
	StartLoggedIn    bool
	// StrictKillSwitch enables opt-in strict session protection for this TUI
	// invocation. Active strict sessions reported by the helper are also
	// inherited automatically regardless of this flag.
	StrictKillSwitch bool
	// Username identifies the already-signed-in account when StartLoggedIn is
	// set; after an in-app login it comes from the login result instead.
	Username       string
	Login          func(ctx context.Context, username, password string) (api.LoginResult, error)
	SubmitTOTP     func(ctx context.Context, code string) error
	LoadServers    func(ctx context.Context) ([]api.LogicalServer, api.VPNAccount, error)
	Connect        func(ctx context.Context, server api.LogicalServer) (vpn.ConnectionStatus, error)
	Disconnect     func(ctx context.Context) error
	Status         func(ctx context.Context) (vpn.ConnectionStatus, error)
	Latency        func(ctx context.Context) (time.Duration, error)
	CheckLeaks     func(ctx context.Context) (diag.LeakReport, error)
	PublicIP       func(ctx context.Context) (string, error)
	LoadUser       func(ctx context.Context) (api.User, error)
	LoadProfiles   func(ctx context.Context) ([]profile.Profile, error)
	PreviewProfile func(ctx context.Context, path string) (profile.Profile, error)
	SaveProfile    func(ctx context.Context, profile profile.Profile) (profile.Profile, error)
	ConnectProfile func(ctx context.Context, profile profile.Profile) (vpn.ConnectionStatus, error)
	OpenBrowser    func(ctx context.Context, url string) error
}

func (d Deps) loginCmd(username, password string) tea.Cmd {
	if d.Login == nil {
		return fakeCmd()
	}
	return func() tea.Msg {
		res, err := d.Login(context.Background(), username, password)
		if err != nil {
			return errMsg{err: err, op: opLogin}
		}
		return loginDoneMsg{res: res}
	}
}

func (d Deps) totpCmd(code string) tea.Cmd {
	if d.SubmitTOTP == nil {
		return fakeCmd()
	}
	return func() tea.Msg {
		if err := d.SubmitTOTP(context.Background(), code); err != nil {
			return errMsg{err: err, op: opTOTP}
		}
		return totpDoneMsg{}
	}
}

func (d Deps) connectCmd(server api.LogicalServer, epoch uint64) tea.Cmd {
	if d.Connect == nil {
		return fakeCmd()
	}
	return func() tea.Msg {
		ctx, cancel := d.operationContext()
		defer cancel()
		st, err := d.Connect(ctx, server)
		if err != nil {
			return d.operationFailure(ctx, err, opAPIConnect, epoch)
		}
		return connStatusMsg{st: st, op: opAPIConnect, epoch: epoch}
	}
}

func (d Deps) disconnectCmd(epoch uint64) tea.Cmd {
	if d.Disconnect == nil {
		return fakeCmd()
	}
	return func() tea.Msg {
		ctx, cancel := d.operationContext()
		defer cancel()
		if err := d.Disconnect(ctx); err != nil {
			return d.operationFailure(ctx, err, opDisconnect, epoch)
		}
		return connStatusMsg{st: vpn.ConnectionStatus{State: vpn.StateDisconnected, Protection: vpn.ProtectionStandard}, op: opDisconnect, epoch: epoch}
	}
}

func (d Deps) startupStatusCmd(epoch uint64) tea.Cmd {
	if d.Status == nil {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := d.operationContext()
		defer cancel()
		st, err := d.Status(ctx)
		if err != nil {
			return errMsg{err: err, op: opStartupStatus, epoch: epoch}
		}
		return connStatusMsg{st: st, op: opStartupStatus, epoch: epoch}
	}
}

func (d Deps) statusCmd(epoch uint64) tea.Cmd {
	if d.Status == nil {
		return fakeCmd()
	}
	return func() tea.Msg {
		ctx, cancel := d.operationContext()
		defer cancel()
		st, err := d.Status(ctx)
		if err != nil {
			return errMsg{err: err, op: opStatus, epoch: epoch}
		}
		return connStatusMsg{st: st, op: opStatus, epoch: epoch}
	}
}

// latencyCmd and leakCmd report failures inside their own msg rather than as
// errMsg: a failed probe is a dashboard detail, not an app-level error.
func (d Deps) latencyCmd() tea.Cmd {
	if d.Latency == nil {
		return fakeCmd()
	}
	return func() tea.Msg {
		dur, err := d.Latency(context.Background())
		return latencyMsg{d: dur, err: err}
	}
}

func (d Deps) leakCmd() tea.Cmd {
	if d.CheckLeaks == nil {
		return fakeCmd()
	}
	return func() tea.Msg {
		rep, err := d.CheckLeaks(context.Background())
		return leakMsg{rep: rep, err: err}
	}
}

func (d Deps) publicIPCmd(real bool) tea.Cmd {
	if d.PublicIP == nil {
		return fakeCmd()
	}
	return func() tea.Msg {
		ip, err := d.PublicIP(context.Background())
		return publicIPMsg{ip: ip, err: err, real: real}
	}
}

func (d Deps) loadUserCmd() tea.Cmd {
	if d.LoadUser == nil {
		return fakeCmd()
	}
	return func() tea.Msg {
		u, err := d.LoadUser(context.Background())
		if err != nil {
			return nil
		}
		return userMsg{u: u}
	}
}

func (d Deps) loadServersCmd() tea.Cmd {
	if d.LoadServers == nil {
		return fakeCmd()
	}
	return func() tea.Msg {
		servers, acct, err := d.LoadServers(context.Background())
		if err != nil {
			return errMsg{err: err, op: opLoadServers}
		}
		return serversLoadedMsg{servers: servers, acct: acct}
	}
}

func (d Deps) loadProfilesCmd() tea.Cmd {
	if d.LoadProfiles == nil {
		return func() tea.Msg { return profilesLoadedMsg{} }
	}
	return func() tea.Msg {
		profiles, err := d.LoadProfiles(context.Background())
		if err != nil {
			return errMsg{err: err, op: opLoadProfiles}
		}
		return profilesLoadedMsg{profiles: profiles}
	}
}

func (d Deps) previewProfileCmd(path string) tea.Cmd {
	if d.PreviewProfile == nil {
		return fakeCmd()
	}
	return func() tea.Msg {
		profile, err := d.PreviewProfile(context.Background(), path)
		if err != nil {
			return errMsg{err: err, op: opProfilePreview}
		}
		return profilePreviewMsg{profile: profile}
	}
}

func (d Deps) saveProfileCmd(profile profile.Profile) tea.Cmd {
	if d.SaveProfile == nil {
		return fakeCmd()
	}
	return func() tea.Msg {
		saved, err := d.SaveProfile(context.Background(), profile)
		if err != nil {
			return errMsg{err: err, op: opProfileSave}
		}
		return profileSavedMsg{profile: saved}
	}
}

func (d Deps) connectProfileCmd(profile profile.Profile, epoch uint64) tea.Cmd {
	if d.ConnectProfile == nil {
		return fakeCmd()
	}
	return func() tea.Msg {
		ctx, cancel := d.operationContext()
		defer cancel()
		status, err := d.ConnectProfile(ctx, profile)
		if err != nil {
			return d.operationFailure(ctx, err, opProfileConnect, epoch)
		}
		return connStatusMsg{st: status, op: opProfileConnect, epoch: epoch}
	}
}

func (d Deps) operationFailure(ctx context.Context, err error, op asyncOp, epoch uint64) operationFailedMsg {
	msg := operationFailedMsg{err: err, op: op, epoch: epoch}
	if d.Status == nil {
		return msg
	}
	msg.status, msg.statusErr = d.Status(ctx)
	msg.known = msg.statusErr == nil
	return msg
}

func (d Deps) openBrowserCmd() tea.Cmd {
	if d.OpenBrowser == nil {
		return fakeCmd()
	}
	return func() tea.Msg {
		if err := d.OpenBrowser(context.Background(), ProtonDownloadsURL); err != nil {
			return errMsg{err: err, op: opBrowserOpen}
		}
		return openBrowserDoneMsg{}
	}
}
