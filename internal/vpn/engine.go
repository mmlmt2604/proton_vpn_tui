package vpn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"proton_vpn_tui/internal/platform"
	"proton_vpn_tui/internal/protection"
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
	State         ConnState
	Server        string
	ExitIP        string
	City          string
	Country       string
	ServerLoad    int
	Features      int
	Endpoint      string
	MTU           int
	Backend       string
	Since         time.Time
	LastHandshake time.Time
	RxBytes       int64
	TxBytes       int64
	Err           string
	Protection    *protection.Status `json:"protection,omitempty"`
}

type protectionController interface {
	Enable(context.Context) error
	Disable(context.Context) error
	SetEndpoint(context.Context, string, uint32) error
	Block(context.Context) error
	Status(context.Context) (protection.Status, error)
}

type Engine struct {
	mu         sync.Mutex
	protection protectionController
	backend    Backend
	dns        netcfg.DNSStrategy
	journal    string
	routeTable func(int) (int, error)
	recovery   recoveryJournal
	state      ConnectionStatus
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
	e.routeTable = netcfg.SelectRoutingTable
	e.protection = protection.New()
	return e
}

func NewEngineWithDeps(backend Backend, dns netcfg.DNSStrategy, journal string) *Engine {
	return &Engine{
		backend: backend,
		dns:     dns,
		journal: journal,
		routeTable: func(start int) (int, error) {
			return start, nil
		},
		state: ConnectionStatus{State: StateDisconnected},
	}
}

func (e *Engine) Up(cfg WireGuardConfig) (result error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.protection != nil {
		defer func() {
			if result != nil {
				result = errors.Join(result, e.protection.Block(context.Background()))
			}
		}()

	}

	if cfg.FwMark == 0 {
		cfg.FwMark = DefaultFwMark
	}
	selectedTable, err := e.routeTable(cfg.FwMark)
	if err != nil {
		selectionErr := fmt.Errorf("select routing table: %w", err)
		e.state.State = StateError
		e.state.Err = selectionErr.Error()
		return selectionErr
	}
	if selectedTable <= 0 || uint64(selectedTable) > uint64(^uint32(0)) {
		return errors.New("WireGuard fwmark must be in 1..4294967295")
	}
	cfg.FwMark = selectedTable
	if e.protection != nil {
		if err := e.protection.SetEndpoint(context.Background(), cfg.Endpoint, uint32(cfg.FwMark)); err != nil {
			return fmt.Errorf("prepare persistent protection: %w", err)
		}
	}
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
		return err
	}
	if err := e.backend.Up(cfg); err != nil {
		e.state.State = StateError
		return err
	}
	e.recovery.Step = "backend-up"
	if err := e.writeJournal(e.recovery); err != nil {
		_ = e.backend.Down()
		return err
	}
	if e.recovery.DNSIntended {
		addrs := make([]netip.Addr, 0, len(cfg.DNS))
		for _, s := range cfg.DNS {
			if addr, err := netip.ParseAddr(s); err == nil {
				addrs = append(addrs, addr)
			}
		}
		if e.dns == nil {
			e.state.State = StateError
			return errors.New("DNS configuration requested but no DNS strategy is available")
		}
		if err := e.dns.Apply(addrs); err != nil {
			_ = e.backend.Down()
			e.state.State = StateError
			return err
		}
		e.recovery.DNSApplied = true
		e.recovery.Step = "dns-applied"
		if err := e.writeJournal(e.recovery); err != nil {
			e.state.State = StateError
			return err
		}
	}
	e.state = ConnectionStatus{
		State: StateConnected, Server: cfg.ServerName, ExitIP: cfg.ExitIP,
		City: cfg.ExitCity, Country: cfg.ExitCountry, ServerLoad: cfg.ServerLoad,
		Features: cfg.Features, Endpoint: cfg.Endpoint, MTU: cfg.MTU,
		Backend: e.backend.Name(), Since: time.Now(),
	}
	return nil
}

func (e *Engine) Down() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.downLocked()
}

func (e *Engine) downLocked() (result error) {
	if e.protection != nil {
		defer func() {
			result = errors.Join(result, e.protection.Block(context.Background()))
		}()
	}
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
	e.state = ConnectionStatus{State: StateDisconnected}
	e.recovery = recoveryJournal{}
	return nil
}

func (e *Engine) Status() (ConnectionStatus, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.protection != nil {
		status, err := e.protection.Status(context.Background())
		e.state.Protection = &status
		if err != nil {
			return e.state, fmt.Errorf("inspect persistent protection: %w", err)
		}
	}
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

func (e *Engine) ReconcileStaleState() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if _, err := os.Stat(e.journal); os.IsNotExist(err) {
		return nil
	}
	return e.downLocked()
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
