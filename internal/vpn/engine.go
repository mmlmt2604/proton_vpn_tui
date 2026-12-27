package vpn

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"proton_vpn_tui/internal/platform"
	"proton_vpn_tui/internal/vpn/netcfg"
)

type ConnState int

const (
	StateDisconnected ConnState = iota
	StateConnecting
	StateConnected
	StateDisconnecting
	StateError
)

type ConnectionStatus struct {
	State            ConnState
	Protection       ProtectionState
	ProtectionDetail string
	Server           string
	ExitIP           string
	City             string
	Country          string
	ServerLoad       int
	Features         int
	Endpoint         string
	MTU              int
	Backend          string
	Since            time.Time
	LastHandshake    time.Time
	RxBytes          int64
	TxBytes          int64
	Err              string
}

type Engine struct {
	mu             sync.Mutex
	env            platform.Env
	backend        Backend
	dns            netcfg.DNSStrategy
	journal        string
	sessionPath    string
	killSwitch     netcfg.KillSwitch
	routeTable     func(int) (int, error)
	ifaceIndex     func(string) (int, error)
	newSessionID   func() (string, error)
	recovery       recoveryJournal
	session        *SessionMarker
	recoveryLocked bool
	possibleGap    bool
	state          ConnectionStatus
}

const recoveryJournalVersion = 2

type recoveryJournal struct {
	Version        int    `json:"version"`
	Step           string `json:"step"`
	FwMark         int    `json:"fwmark"`
	IPv4           bool   `json:"ipv4"`
	IPv6           bool   `json:"ipv6"`
	LeakProtection bool   `json:"leak_protection"`
	DNSIntended    bool   `json:"dns_intended"`
	DNSApplied     bool   `json:"dns_applied"`
}

type cleanupConfigurer interface {
	SetCleanupConfig(fwmark int, ipv4, ipv6, leakProtection bool)
}

func NewEngine(env platform.Env) *Engine {
	b, _ := SelectBackend(env)
	e := NewEngineWithDeps(b, netcfg.SelectDNS(env), "/run/pvpn/state.json")
	e.env = env
	e.routeTable = netcfg.SelectRoutingTable
	e.killSwitch = netcfg.NewPlatformKillSwitch()
	e.sessionPath = DefaultSessionMarkerPath
	e.ifaceIndex = netcfg.LookupInterfaceIndex
	return e
}

func NewEngineWithDeps(backend Backend, dns netcfg.DNSStrategy, journal string) *Engine {
	return &Engine{
		env:         platform.Env{Kind: platform.EnvLinux},
		backend:     backend,
		dns:         dns,
		journal:     journal,
		sessionPath: filepath.Join(filepath.Dir(journal), "killswitch.json"),
		routeTable: func(start int) (int, error) {
			return start, nil
		},
		ifaceIndex: func(string) (int, error) {
			return 1, nil
		},
		newSessionID: defaultNewSessionID,
		state: ConnectionStatus{
			State:      StateDisconnected,
			Protection: ProtectionStandard,
		},
	}
}

// ConfigureKillSwitch overrides platform environment, firewall driver, marker
// path, and interface index lookup for tests and custom wiring.
func (e *Engine) ConfigureKillSwitch(env platform.Env, ks netcfg.KillSwitch, sessionPath string, ifaceIndex func(string) (int, error)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.env = env
	e.killSwitch = ks
	if sessionPath != "" {
		e.sessionPath = sessionPath
	}
	if ifaceIndex != nil {
		e.ifaceIndex = ifaceIndex
	}
}

// IsStrictActive reports whether a strict kill-switch session or recovery lock
// currently governs this engine.
func (e *Engine) IsStrictActive() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.isStrictLocked()
}

func (e *Engine) isStrictLocked() bool {
	return e.session != nil || e.recoveryLocked
}

// NeedsRecoverySocket reports whether the helper should stay listening even if
// startup reconciliation returned an error, so status and recovery remain
// reachable.
func (e *Engine) NeedsRecoverySocket() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.session != nil || e.recoveryLocked || e.state.Protection.IsStrict()
}

func (e *Engine) Up(cfg WireGuardConfig) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.isStrictLocked() {
		return fmt.Errorf("%w: legacy up rejected while strict kill switch is active", ErrStrictActive)
	}
	_, err := e.upTunnelLocked(cfg)
	if err == nil {
		e.state.Protection = ProtectionStandard
		e.state.ProtectionDetail = ""
	}
	return err
}

func (e *Engine) upTunnelLocked(cfg WireGuardConfig) (int, error) {
	if cfg.FwMark == 0 {
		cfg.FwMark = DefaultFwMark
	}
	selectedTable, err := e.routeTable(cfg.FwMark)
	if err != nil {
		selectionErr := fmt.Errorf("select routing table: %w", err)
		e.state.State = StateError
		e.state.Err = selectionErr.Error()
		return 0, selectionErr
	}
	cfg.FwMark = selectedTable
	ipv4, ipv6 := netcfg.RouteFamilies(cfg.AllowedIPs)
	e.recovery = recoveryJournal{
		Version:        recoveryJournalVersion,
		Step:           "starting",
		FwMark:         cfg.FwMark,
		IPv4:           ipv4,
		IPv6:           ipv6,
		LeakProtection: true,
		DNSIntended:    len(cfg.DNS) > 0,
	}
	e.configureBackendCleanup()
	e.state.State = StateConnecting
	if err := e.writeJournal(e.recovery); err != nil {
		e.state.State = StateError
		e.state.Err = err.Error()
		return 0, err
	}
	if err := e.backend.Up(cfg); err != nil {
		e.state.State = StateError
		e.state.Err = err.Error()
		return 0, err
	}
	e.recovery.Step = "backend-up"
	if err := e.writeJournal(e.recovery); err != nil {
		_ = e.backend.Down()
		e.state.State = StateError
		e.state.Err = err.Error()
		return 0, err
	}
	if e.recovery.DNSIntended {
		addrs := make([]netip.Addr, 0, len(cfg.DNS))
		for _, s := range cfg.DNS {
			if addr, err := netip.ParseAddr(s); err == nil {
				addrs = append(addrs, addr)
			}
		}
		if e.dns == nil {
			err := errors.New("DNS configuration requested but no DNS strategy is available")
			e.state.State = StateError
			e.state.Err = err.Error()
			return 0, err
		}
		if err := e.dns.Apply(addrs); err != nil {
			_ = e.backend.Down()
			e.state.State = StateError
			e.state.Err = err.Error()
			return 0, err
		}
		e.recovery.DNSApplied = true
		e.recovery.Step = "dns-applied"
		if err := e.writeJournal(e.recovery); err != nil {
			e.state.State = StateError
			e.state.Err = err.Error()
			return 0, err
		}
	}
	prot := e.state.Protection.Normalized()
	protDetail := e.state.ProtectionDetail
	e.state = ConnectionStatus{
		State: StateConnected, Protection: prot, ProtectionDetail: protDetail,
		Server: cfg.ServerName, ExitIP: cfg.ExitIP,
		City: cfg.ExitCity, Country: cfg.ExitCountry, ServerLoad: cfg.ServerLoad,
		Features: cfg.Features, Endpoint: cfg.Endpoint, MTU: cfg.MTU,
		Backend: e.backend.Name(), Since: time.Now(),
	}
	return cfg.FwMark, nil
}

// Connect brings up or switches a tunnel in either standard or strict mode
// under Engine.mu. Strict mode installs and verifies the closed firewall policy
// before tearing down any existing tunnel and keeps the block armed on failure.
func (e *Engine) Connect(cfg WireGuardConfig, opts ConnectOptions) (ConnectionStatus, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if !opts.Strict {
		if e.isStrictLocked() {
			return e.state, fmt.Errorf("%w: cannot downgrade an active strict session to standard mode; disconnect first or connect in strict mode", ErrStrictActive)
		}
		if e.state.State != StateDisconnected || e.tunnelJournalExists() {
			if err := e.downTunnelLocked(); err != nil {
				return e.state, fmt.Errorf("stop existing tunnel: %w", err)
			}
		}
		if _, err := e.upTunnelLocked(cfg); err != nil {
			rollbackErr := e.downTunnelLocked()
			return e.state, errors.Join(err, wrapTunnelRollback(rollbackErr))
		}
		e.state.Protection = ProtectionStandard
		e.state.ProtectionDetail = ""
		return e.state, nil
	}

	return e.connectStrictLocked(cfg, opts)
}

func (e *Engine) connectStrictLocked(cfg WireGuardConfig, opts ConnectOptions) (ConnectionStatus, error) {
	if e.recoveryLocked {
		return e.state, fmt.Errorf("%w: %s", ErrRecoveryLocked, AdminRecoveryGuidance)
	}
	if e.env.Kind != platform.EnvLinux {
		return e.state, fmt.Errorf("%w (detected %s)", ErrStrictUnsupported, e.env.Kind)
	}
	if e.killSwitch == nil {
		return e.state, netcfg.ErrKillSwitchUnavailable
	}
	if err := e.killSwitch.Available(); err != nil {
		return e.state, err
	}
	if e.session != nil {
		if err := authorizeSessionUID(opts.OwnerUID, e.session.OwnerUID); err != nil {
			return e.state, err
		}
	}

	peer, err := ValidateStrictConfig(cfg)
	if err != nil {
		return e.state, err
	}

	// Arm or tighten the closed policy before touching any existing tunnel.
	if e.session == nil {
		sessionID, err := e.newSessionID()
		if err != nil {
			return e.state, err
		}
		marker := SessionMarker{
			Version:   sessionMarkerVersion,
			SessionID: sessionID,
			OwnerUID:  opts.OwnerUID,
			Phase:     PhaseInstalling,
		}
		if err := writeSessionMarkerAtomic(e.sessionPath, marker); err != nil {
			return e.state, fmt.Errorf("record strict kill switch intent (protection was never confirmed): %w", err)
		}
		closed := netcfg.KillSwitchPolicy{
			Mode:      netcfg.KillSwitchModeClosed,
			SessionID: sessionID,
		}
		if err := e.killSwitch.Apply(closed); err != nil {
			insp, inspectErr := e.killSwitch.Inspect()
			if inspectErr == nil && !insp.Present {
				_ = removeSessionMarker(e.sessionPath)
				return e.state, fmt.Errorf("install strict kill switch (protection was never confirmed): %w", err)
			}
			e.recoveryLocked = true
			e.state.Protection = ProtectionUnknown
			e.state.ProtectionDetail = fmt.Sprintf("initial firewall installation failed and table state is uncertain: %v", err)
			return e.state, fmt.Errorf("install strict kill switch (protection state unknown): %w", err)
		}
		marker.Phase = PhaseActive
		if err := writeSessionMarkerAtomic(e.sessionPath, marker); err != nil {
			// Guard is verified active on the host; keep session active in memory
			// and lock recovery if persistence failed.
			e.session = &marker
			e.state.Protection = ProtectionBlocked
			e.state.ProtectionDetail = "firewall armed, but failed to persist active phase"
			return e.state, fmt.Errorf("persist active kill switch marker: %w", err)
		}
		e.session = &marker
		e.possibleGap = false
		e.state.Protection = ProtectionBlocked
		e.state.ProtectionDetail = "traffic blocked during tunnel setup"
	} else {
		closed := netcfg.KillSwitchPolicy{
			Mode:      netcfg.KillSwitchModeClosed,
			SessionID: e.session.SessionID,
		}
		if err := e.killSwitch.Apply(closed); err != nil {
			e.refreshStrictProtectionLocked()
			return e.state, fmt.Errorf("close kill switch policy before switch (existing guard preserved): %w", err)
		}
		e.state.Protection = ProtectionBlocked
		e.state.ProtectionDetail = "traffic blocked during server switch"
	}

	// Tear down the old tunnel while protected by the closed policy.
	if e.state.State != StateDisconnected || e.tunnelJournalExists() {
		if err := e.downTunnelLocked(); err != nil {
			e.state.State = StateError
			e.state.Err = err.Error()
			e.state.Protection = ProtectionBlocked
			e.state.ProtectionDetail = "previous tunnel teardown failed; direct traffic remains blocked"
			return e.state, fmt.Errorf("stop existing tunnel under kill switch: %w", err)
		}
	}

	actualMark, err := e.upTunnelLocked(cfg)
	if err != nil {
		rollbackErr := e.downTunnelLocked()
		e.state.State = StateError
		e.state.Err = errors.Join(err, wrapTunnelRollback(rollbackErr)).Error()
		e.state.Protection = ProtectionBlocked
		e.state.ProtectionDetail = "tunnel setup failed; direct traffic remains blocked"
		return e.state, errors.Join(err, wrapTunnelRollback(rollbackErr))
	}

	ifIdx, err := e.ifaceIndex(InterfaceName)
	if err != nil || ifIdx <= 0 {
		if err == nil {
			err = fmt.Errorf("invalid interface index %d for %s", ifIdx, InterfaceName)
		}
		rollbackErr := e.downTunnelLocked()
		joined := errors.Join(fmt.Errorf("resolve tunnel interface %s: %w", InterfaceName, err), wrapTunnelRollback(rollbackErr))
		e.state.State = StateError
		e.state.Err = joined.Error()
		e.state.Protection = ProtectionBlocked
		e.state.ProtectionDetail = "tunnel interface verification failed; direct traffic remains blocked"
		return e.state, joined
	}

	tunnelPolicy := netcfg.KillSwitchPolicy{
		Mode:           netcfg.KillSwitchModeTunnel,
		SessionID:      e.session.SessionID,
		Interface:      InterfaceName,
		InterfaceIndex: ifIdx,
		FwMark:         uint32(actualMark),
		Peer:           peer,
	}
	if err := e.killSwitch.Apply(tunnelPolicy); err != nil {
		rollbackErr := e.downTunnelLocked()
		closedErr := e.killSwitch.Apply(netcfg.KillSwitchPolicy{
			Mode:      netcfg.KillSwitchModeClosed,
			SessionID: e.session.SessionID,
		})
		joined := errors.Join(fmt.Errorf("commit tunnel kill switch policy: %w", err), wrapTunnelRollback(rollbackErr))
		e.state.State = StateError
		e.state.Err = joined.Error()
		if closedErr != nil {
			e.recoveryLocked = true
			e.state.Protection = ProtectionUnknown
			e.state.ProtectionDetail = fmt.Sprintf("tunnel policy commit failed and closed fallback could not be verified: %v", closedErr)
			return e.state, errors.Join(joined, closedErr)
		}
		e.state.Protection = ProtectionBlocked
		e.state.ProtectionDetail = "tunnel policy commit failed; direct traffic remains blocked"
		return e.state, joined
	}

	e.possibleGap = false
	e.state.Protection = ProtectionArmed
	e.state.ProtectionDetail = ""
	return e.state, nil
}

// Disconnect explicitly releases the tunnel and any active strict kill switch.
// For strict sessions, it closes output to loopback, restores DNS/routes and
// stops WireGuard, persists release intent, removes the verified owned table
// last, verifies absence, and clears the marker.
func (e *Engine) Disconnect(callerUID int) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.recoveryLocked {
		return fmt.Errorf("%w: %s", ErrRecoveryLocked, AdminRecoveryGuidance)
	}
	if e.session == nil {
		if err := e.downTunnelLocked(); err != nil {
			return err
		}
		e.state.Protection = ProtectionStandard
		e.state.ProtectionDetail = ""
		return nil
	}
	if err := authorizeSessionUID(callerUID, e.session.OwnerUID); err != nil {
		return err
	}
	if e.killSwitch == nil {
		e.recoveryLocked = true
		e.state.Protection = ProtectionUnknown
		e.state.ProtectionDetail = "kill switch driver unavailable during release"
		return netcfg.ErrKillSwitchUnavailable
	}

	// Step 1: Ensure traffic is blocked before restoring DNS and routes, unless
	// we are resuming a release whose table was already deleted.
	insp, inspectErr := e.killSwitch.Inspect()
	if inspectErr != nil {
		e.state.Protection = ProtectionUnknown
		e.state.ProtectionDetail = fmt.Sprintf("failed to inspect firewall before disconnect: %v", inspectErr)
		return inspectErr
	}
	if insp.Present {
		if insp.Ownership != netcfg.OwnershipOwned || insp.SessionID != e.session.SessionID {
			e.recoveryLocked = true
			e.state.Protection = ProtectionUnknown
			e.state.ProtectionDetail = "firewall table ownership does not match active session"
			return fmt.Errorf("%w: %s", ErrRecoveryLocked, AdminRecoveryGuidance)
		}
		if err := e.killSwitch.Apply(netcfg.KillSwitchPolicy{
			Mode:      netcfg.KillSwitchModeClosed,
			SessionID: e.session.SessionID,
		}); err != nil {
			e.refreshStrictProtectionLocked()
			return fmt.Errorf("close kill switch policy before disconnect: %w", err)
		}
		e.state.Protection = ProtectionBlocked
		e.state.ProtectionDetail = "disconnecting under firewall block"
	} else if e.session.Phase != PhaseReleasing {
		e.recoveryLocked = true
		e.state.Protection = ProtectionUnknown
		e.state.ProtectionDetail = "owned firewall table missing during disconnect"
		return fmt.Errorf("owned kill switch table missing during disconnect; %s", AdminRecoveryGuidance)
	}

	// Step 2: Restore DNS, routes, and WireGuard backend while blocked.
	if err := e.downTunnelLocked(); err != nil {
		e.state.State = StateError
		e.state.Err = err.Error()
		if insp.Present {
			e.state.Protection = ProtectionBlocked
			e.state.ProtectionDetail = "cleanup failed; direct traffic remains blocked — retry disconnect"
		}
		return err
	}

	// Step 3: Record release intent before deleting the owned table.
	releasing := *e.session
	releasing.Phase = PhaseReleasing
	if err := writeSessionMarkerAtomic(e.sessionPath, releasing); err != nil {
		e.state.State = StateError
		e.state.Err = err.Error()
		e.state.Protection = ProtectionBlocked
		e.state.ProtectionDetail = "failed to record release intent; direct traffic remains blocked"
		return fmt.Errorf("record kill switch release intent: %w", err)
	}
	e.session = &releasing

	// Step 4: Delete the owned table last and verify absence.
	if err := e.killSwitch.Remove(releasing.SessionID); err != nil {
		e.state.State = StateError
		e.state.Err = err.Error()
		e.refreshStrictProtectionLocked()
		return fmt.Errorf("remove kill switch table: %w", err)
	}

	// Step 5: Clear the session marker only after table absence is verified.
	if err := removeSessionMarker(e.sessionPath); err != nil {
		e.recoveryLocked = true
		e.state.State = StateError
		e.state.Err = err.Error()
		e.state.Protection = ProtectionUnknown
		e.state.ProtectionDetail = "firewall removed, but session marker could not be deleted"
		return err
	}

	e.session = nil
	e.possibleGap = false
	e.state = ConnectionStatus{
		State:      StateDisconnected,
		Protection: ProtectionStandard,
	}
	return nil
}

// HandleShutdown handles helper process termination signals (SIGINT/SIGTERM).
// In standard mode it tears down the tunnel; in strict mode it never releases
// the firewall guard and instead leaves the session blocked for recovery.
func (e *Engine) HandleShutdown() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if !e.isStrictLocked() {
		return e.downTunnelLocked()
	}
	if e.recoveryLocked || e.session == nil || e.killSwitch == nil {
		return nil
	}
	// Restrict output to loopback before cleaning the tunnel; never delete the
	// owned table or session marker on shutdown.
	if err := e.killSwitch.Apply(netcfg.KillSwitchPolicy{
		Mode:      netcfg.KillSwitchModeClosed,
		SessionID: e.session.SessionID,
	}); err == nil {
		e.state.Protection = ProtectionBlocked
		e.state.ProtectionDetail = "helper stopped; direct traffic remains blocked"
		_ = e.downTunnelLocked()
	}
	return nil
}

func (e *Engine) Down() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.isStrictLocked() {
		return fmt.Errorf("%w: legacy down rejected while strict kill switch is active; use explicit disconnect", ErrStrictActive)
	}
	if err := e.downTunnelLocked(); err != nil {
		return err
	}
	e.state.Protection = ProtectionStandard
	e.state.ProtectionDetail = ""
	return nil
}

func (e *Engine) tunnelJournalExists() bool {
	_, err := os.Stat(e.journal)
	return err == nil
}

func (e *Engine) downTunnelLocked() error {
	if e.state.State == StateDisconnected {
		if _, err := os.Stat(e.journal); errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	recovery, journalErr := e.recoveryForCleanup()
	e.recovery = recovery
	e.configureBackendCleanup()
	e.state.State = StateDisconnecting
	var cleanupErrs []error
	if journalErr != nil {
		cleanupErrs = append(cleanupErrs, journalErr)
	}
	if e.dns != nil && (recovery.DNSIntended || recovery.DNSApplied) {
		if err := e.dns.Restore(); err != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("restore DNS: %w", err))
		}
	}
	if e.backend != nil {
		if err := e.backend.Down(); err != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("stop WireGuard backend: %w", err))
		}
	}
	if len(cleanupErrs) == 0 {
		if err := os.Remove(e.journal); err != nil && !errors.Is(err, os.ErrNotExist) {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("remove recovery journal: %w", err))
		}
	}
	if err := errors.Join(cleanupErrs...); err != nil {
		e.state.State = StateError
		e.state.Err = err.Error()
		return err
	}
	prot := e.state.Protection.Normalized()
	protDetail := e.state.ProtectionDetail
	e.state = ConnectionStatus{
		State:            StateDisconnected,
		Protection:       prot,
		ProtectionDetail: protDetail,
	}
	e.recovery = recoveryJournal{}
	return nil
}

func (e *Engine) Status() (ConnectionStatus, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if !e.isStrictLocked() {
		e.state.Protection = ProtectionStandard
		if e.state.State != StateConnected {
			return e.state, nil
		}
		if e.backend != nil {
			rx, tx, hs, err := e.backend.Stats()
			if err != nil {
				return e.state, err
			}
			e.state.RxBytes, e.state.TxBytes, e.state.LastHandshake = rx, tx, hs
		}
		return e.state, nil
	}

	e.refreshStrictProtectionLocked()
	return e.state, nil
}

func (e *Engine) refreshStrictProtectionLocked() {
	if e.recoveryLocked {
		e.state.Protection = ProtectionUnknown
		if e.state.ProtectionDetail == "" {
			e.state.ProtectionDetail = "kill switch state unknown; recovery required"
		}
		return
	}
	if e.session == nil || e.killSwitch == nil {
		e.state.Protection = ProtectionUnknown
		e.state.ProtectionDetail = "strict session driver unavailable"
		return
	}
	insp, err := e.killSwitch.Inspect()
	if err != nil {
		e.state.Protection = ProtectionUnknown
		e.state.ProtectionDetail = fmt.Sprintf("firewall inspection failed: %v", err)
		return
	}
	if !insp.Present || insp.Ownership != netcfg.OwnershipOwned || !insp.Valid || insp.SessionID != e.session.SessionID {
		e.state.Protection = ProtectionUnknown
		if !insp.Present {
			e.state.ProtectionDetail = "owned firewall table is missing"
		} else {
			e.state.ProtectionDetail = fmt.Sprintf("owned firewall verification failed (%s)", insp.Detail)
		}
		if e.state.State == StateConnected {
			e.state.State = StateError
			e.state.Err = e.state.ProtectionDetail
		}
		return
	}

	switch insp.Mode {
	case netcfg.KillSwitchModeClosed:
		e.state.Protection = ProtectionBlocked
		if e.state.ProtectionDetail == "" {
			if e.possibleGap {
				e.state.ProtectionDetail = "re-armed after possible protection gap on restart"
			} else {
				e.state.ProtectionDetail = "direct traffic blocked"
			}
		}
		if e.state.State == StateConnected {
			e.state.State = StateError
			e.state.Err = "tunnel closed while firewall remains armed"
		}
	case netcfg.KillSwitchModeTunnel:
		liveIdx, idxErr := e.ifaceIndex(insp.Interface)
		ifaceMatches := idxErr == nil && liveIdx == insp.IfIndex
		if !ifaceMatches {
			// Default-drop output chain remains intact while the bound tunnel
			// interface is gone: direct traffic is blocked without a usable tunnel.
			e.state.Protection = ProtectionBlocked
			e.state.ProtectionDetail = fmt.Sprintf("tunnel interface %s unavailable; direct traffic blocked", insp.Interface)
			e.state.State = StateError
			if idxErr != nil {
				e.state.Err = fmt.Sprintf("tunnel interface %s missing: %v", insp.Interface, idxErr)
			} else {
				e.state.Err = fmt.Sprintf("tunnel interface %s index changed (%d != %d)", insp.Interface, liveIdx, insp.IfIndex)
			}
			return
		}
		if e.state.State != StateConnected {
			e.state.Protection = ProtectionBlocked
			e.state.ProtectionDetail = "tunnel not connected; direct traffic blocked"
			return
		}
		if e.backend != nil {
			rx, tx, hs, statsErr := e.backend.Stats()
			if statsErr != nil {
				// Keep status available even when WireGuard stats fail.
				e.state.Protection = ProtectionBlocked
				e.state.ProtectionDetail = fmt.Sprintf("WireGuard stats unavailable (%v); direct traffic blocked", statsErr)
				e.state.State = StateError
				e.state.Err = statsErr.Error()
				return
			}
			e.state.RxBytes, e.state.TxBytes, e.state.LastHandshake = rx, tx, hs
		}
		e.state.Protection = ProtectionArmed
		e.state.ProtectionDetail = ""
	default:
		e.state.Protection = ProtectionUnknown
		e.state.ProtectionDetail = fmt.Sprintf("unrecognized firewall mode %q", insp.Mode)
	}
}

func (e *Engine) ReconcileStaleState() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	marker, markerPresent, markerErr := readSessionMarker(e.sessionPath)
	insp, inspected, inspectErr := inspectKillSwitchSafe(e.killSwitch)

	// Row 1: Both absent (and nft is either absent/clean or unavailable in standard mode).
	if !markerPresent && (!inspected || (inspectErr == nil && !insp.Present)) {
		if _, err := os.Stat(e.journal); os.IsNotExist(err) {
			e.state.Protection = ProtectionStandard
			e.state.ProtectionDetail = ""
			return nil
		}
		if err := e.downTunnelLocked(); err != nil {
			return err
		}
		e.state.Protection = ProtectionStandard
		e.state.ProtectionDetail = ""
		return nil
	}

	// Row 6: Unreadable marker, failed inspection, or foreign/unmatched table.
	if markerErr != nil {
		e.lockRecoveryLocked(fmt.Sprintf("unreadable kill switch marker: %v", markerErr))
		return fmt.Errorf("%w: %v (%s)", ErrRecoveryLocked, markerErr, AdminRecoveryGuidance)
	}
	if !inspected || inspectErr != nil {
		e.lockRecoveryLocked(fmt.Sprintf("failed to inspect kill switch firewall: %v", inspectErr))
		return fmt.Errorf("%w: %v (%s)", ErrRecoveryLocked, inspectErr, AdminRecoveryGuidance)
	}
	if !markerPresent && insp.Present {
		e.lockRecoveryLocked(fmt.Sprintf("unexpected nftables table inet pvpn present without session marker (%s)", insp.Detail))
		return fmt.Errorf("%w: table inet pvpn exists without session marker (%s)", ErrRecoveryLocked, AdminRecoveryGuidance)
	}
	if insp.Present && (insp.Ownership != netcfg.OwnershipOwned || insp.SessionID != marker.SessionID) {
		e.lockRecoveryLocked(fmt.Sprintf("firewall table ownership mismatch (owned=%v session=%q expected=%q)",
			insp.Ownership == netcfg.OwnershipOwned, insp.SessionID, marker.SessionID))
		return fmt.Errorf("%w: firewall table does not match marker session %q (%s)", ErrRecoveryLocked, marker.SessionID, AdminRecoveryGuidance)
	}

	e.session = &marker

	switch marker.Phase {
	case PhaseInstalling, PhaseActive:
		if insp.Present {
			// Row 2: Installing or active, matching table -> restrict to loopback
			// before cleaning stale tunnel; stay blocked.
			if err := e.killSwitch.Apply(netcfg.KillSwitchPolicy{
				Mode:      netcfg.KillSwitchModeClosed,
				SessionID: marker.SessionID,
			}); err != nil {
				e.lockRecoveryLocked(fmt.Sprintf("failed to tighten kill switch on recovery: %v", err))
				return err
			}
			if marker.Phase == PhaseInstalling {
				marker.Phase = PhaseActive
				if err := writeSessionMarkerAtomic(e.sessionPath, marker); err != nil {
					e.lockRecoveryLocked(fmt.Sprintf("failed to persist active phase on recovery: %v", err))
					return err
				}
				e.session = &marker
			}
			e.state.Protection = ProtectionBlocked
			e.state.ProtectionDetail = "traffic blocked after helper restart; reconnect or disconnect"
			if e.tunnelJournalExists() {
				if err := e.downTunnelLocked(); err != nil {
					e.state.State = StateError
					e.state.Err = err.Error()
					return err
				}
			}
			return nil
		}

		// Row 3: Installing or active, table absent -> report possible gap,
		// show unknown until closed policy is reinstalled and verified, then clean.
		e.possibleGap = true
		e.state.Protection = ProtectionUnknown
		e.state.ProtectionDetail = "possible protection gap: firewall table was missing on restart"
		if err := e.killSwitch.Apply(netcfg.KillSwitchPolicy{
			Mode:      netcfg.KillSwitchModeClosed,
			SessionID: marker.SessionID,
		}); err != nil {
			e.lockRecoveryLocked(fmt.Sprintf("possible protection gap and failed to reinstall closed policy: %v", err))
			return err
		}
		if marker.Phase == PhaseInstalling {
			marker.Phase = PhaseActive
			if err := writeSessionMarkerAtomic(e.sessionPath, marker); err != nil {
				e.lockRecoveryLocked(fmt.Sprintf("failed to persist active phase after gap recovery: %v", err))
				return err
			}
			e.session = &marker
		}
		e.state.Protection = ProtectionBlocked
		e.state.ProtectionDetail = "re-armed after possible protection gap on restart; reconnect or disconnect"
		if e.tunnelJournalExists() {
			if err := e.downTunnelLocked(); err != nil {
				e.state.State = StateError
				e.state.Err = err.Error()
				return err
			}
		}
		return nil

	case PhaseReleasing:
		// Rows 4 & 5: Releasing -> verify tunnel teardown, remove table if present,
		// clear marker.
		if insp.Present {
			if err := e.killSwitch.Apply(netcfg.KillSwitchPolicy{
				Mode:      netcfg.KillSwitchModeClosed,
				SessionID: marker.SessionID,
			}); err != nil {
				e.lockRecoveryLocked(fmt.Sprintf("failed to hold block while resuming release: %v", err))
				return err
			}
			e.state.Protection = ProtectionBlocked
			e.state.ProtectionDetail = "resuming disconnect under firewall block"
		}
		if e.tunnelJournalExists() {
			if err := e.downTunnelLocked(); err != nil {
				e.state.State = StateError
				e.state.Err = err.Error()
				return err
			}
		}
		if insp.Present {
			if err := e.killSwitch.Remove(marker.SessionID); err != nil {
				e.state.State = StateError
				e.state.Err = err.Error()
				e.refreshStrictProtectionLocked()
				return err
			}
		}
		if err := removeSessionMarker(e.sessionPath); err != nil {
			e.lockRecoveryLocked(fmt.Sprintf("failed to clear releasing marker: %v", err))
			return err
		}
		e.session = nil
		e.possibleGap = false
		e.state = ConnectionStatus{
			State:      StateDisconnected,
			Protection: ProtectionStandard,
		}
		return nil

	default:
		e.lockRecoveryLocked(fmt.Sprintf("unsupported session phase %q", marker.Phase))
		return fmt.Errorf("%w: unsupported session phase %q", ErrRecoveryLocked, marker.Phase)
	}
}

func (e *Engine) lockRecoveryLocked(detail string) {
	e.recoveryLocked = true
	e.state.State = StateError
	e.state.Err = detail
	e.state.Protection = ProtectionUnknown
	e.state.ProtectionDetail = detail
}

func wrapTunnelRollback(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("roll back tunnel: %w", err)
}

func (e *Engine) configureBackendCleanup() {
	if configurable, ok := e.backend.(cleanupConfigurer); ok {
		configurable.SetCleanupConfig(e.recovery.FwMark, e.recovery.IPv4, e.recovery.IPv6, e.recovery.LeakProtection)
	}
}

func legacyRecoveryJournal() recoveryJournal {
	return recoveryJournal{
		FwMark:      DefaultFwMark,
		IPv4:        true,
		IPv6:        true,
		DNSIntended: true,
	}
}

func (e *Engine) recoveryForCleanup() (recoveryJournal, error) {
	data, err := os.ReadFile(e.journal)
	if errors.Is(err, os.ErrNotExist) {
		if e.recovery.Version != 0 {
			return e.recovery, nil
		}
		return legacyRecoveryJournal(), nil
	}
	if err != nil {
		return legacyRecoveryJournal(), fmt.Errorf("read recovery journal: %w", err)
	}

	var version struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(data, &version); err != nil {
		return legacyRecoveryJournal(), fmt.Errorf("decode recovery journal: %w", err)
	}
	if version.Version == 0 {
		return legacyRecoveryJournal(), nil
	}
	if version.Version != 1 && version.Version != recoveryJournalVersion {
		return legacyRecoveryJournal(), fmt.Errorf("unsupported recovery journal version %d", version.Version)
	}
	var recovery recoveryJournal
	if err := json.Unmarshal(data, &recovery); err != nil {
		return legacyRecoveryJournal(), fmt.Errorf("decode recovery journal: %w", err)
	}
	if recovery.FwMark == 0 {
		recovery.FwMark = DefaultFwMark
	}
	return recovery, nil
}

func (e *Engine) writeJournal(recovery recoveryJournal) error {
	if err := os.MkdirAll(filepath.Dir(e.journal), 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(recovery)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(e.journal), ".state-*")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer os.Remove(name)
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(b); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(name, e.journal)
}
