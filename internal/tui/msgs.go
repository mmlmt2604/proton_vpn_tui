package tui

import (
	"time"

	"proton_vpn_tui/internal/api"
	"proton_vpn_tui/internal/diag"
	"proton_vpn_tui/internal/profile"
	"proton_vpn_tui/internal/vpn"
)

type loginDoneMsg struct{ res api.LoginResult }
type totpDoneMsg struct{}

// userMsg carries the account identity for the header; fetch failures are
// dropped since the typed login name remains a fine fallback.
type userMsg struct{ u api.User }
type serversLoadedMsg struct {
	servers []api.LogicalServer
	acct    api.VPNAccount
}
type connProgressMsg struct{ step string }

// asyncOp identifies the command that produced a shared result message. The
// zero value intentionally retains the legacy unscoped behavior used by model
// unit tests and direct status injection.
type asyncOp uint8

const (
	opNone asyncOp = iota
	opLogin
	opTOTP
	opLoadServers
	opLoadProfiles
	opProfilePreview
	opProfileSave
	opBrowserOpen
	opAPIConnect
	opProfileConnect
	opStatus
	opDisconnect
)

type connStatusMsg struct {
	st    vpn.ConnectionStatus
	op    asyncOp
	epoch uint64
}

// operationFailedMsg reports a mutating connection command failure together
// with the authoritative status reconciliation attempted before the command
// completed. known is false when no reliable post-failure state was obtained.
type operationFailedMsg struct {
	err       error
	status    vpn.ConnectionStatus
	statusErr error
	known     bool
	op        asyncOp
	epoch     uint64
}
type statsTickMsg time.Time
type latencyMsg struct {
	d   time.Duration
	err error
}
type leakMsg struct {
	rep diag.LeakReport
	err error
}

// publicIPMsg carries a public-IP probe result. real marks the pre-tunnel
// fetch that establishes the "real IP" baseline the VPN must hide.
type publicIPMsg struct {
	ip   string
	err  error
	real bool
}

// switchServersMsg asks the app to show the server list while staying
// connected, so the user can pick a new endpoint.
type switchServersMsg struct{}

type chooseImportMsg struct{}
type backToImportMsg struct{}
type chooseLegacyLoginMsg struct{}
type profilesLoadedMsg struct{ profiles []profile.Profile }
type profilePreviewMsg struct{ profile profile.Profile }
type profileSavedMsg struct{ profile profile.Profile }
type openBrowserDoneMsg struct{}
type importAnotherMsg struct{}
type chooseMethodMsg struct{}

type errMsg struct {
	status *vpn.ConnectionStatus
	err    error
	fatal  bool
	op     asyncOp
	epoch  uint64
}
