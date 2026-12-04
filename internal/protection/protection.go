// Package protection owns persistent, opt-in distribution firewall protection.
// Tunnel teardown must never remove this package's table or configuration.
package protection

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

const (
	Table             = "pvpn_protection"
	Interface         = "pvpn0"
	DefaultConfigPath = "/etc/pvpn/protection.json"
	DefaultLockPath   = "/run/pvpn/protection.lock"
)

type State string

const (
	Disabled         State = "disabled"
	Blocked          State = "blocked"
	Connected        State = "connected"
	EnforcementError State = "enforcement-error"
)

var (
	ErrOwnership             = errors.New("protection table ownership conflict")
	ErrUnavailable           = errors.New("nftables unavailable")
	ErrEnforcement           = errors.New("protection enforcement failed")
	ErrConfiguration         = errors.New("invalid protection configuration")
	ErrPreResolutionRequired = errors.New("endpoint hostname requires pre-resolution")
)

// Config contains intent only. Endpoint exceptions do not survive boot restore.
type Config struct {
	Version int  `json:"version"`
	Enabled bool `json:"enabled"`
}

type Status struct {
	Requested           bool     `json:"requested"`
	ConfigValid         bool     `json:"config_valid"`
	InspectionAvailable bool     `json:"inspection_available"`
	State               State    `json:"state"`
	TablePresent        bool     `json:"table_present"`
	Enforced            bool     `json:"enforced"`
	Endpoint            string   `json:"endpoint,omitempty"`
	EndpointMark        uint32   `json:"endpoint_mark,omitempty"`
	BootProtection      string   `json:"boot_protection"`
	Limitations         []string `json:"limitations"`
}

// Runner executes nft with arguments and stdin, never through a shell. Manager
// bounds every invocation even when a caller supplies a longer-lived context.
type Runner func(context.Context, []byte, ...string) ([]byte, error)

// Set overrides before use. Mutation methods serialize across processes using
// LockPath; do not share a lock path with the tunnel engine's lifecycle lock.
type Manager struct {
	ConfigPath string
	LockPath   string
	Runner     Runner
	TunnelUp   func() bool
	Timeout    time.Duration
}

func New() *Manager {
	return &Manager{
		ConfigPath: DefaultConfigPath, LockPath: DefaultLockPath,
		Runner: runNFT, Timeout: 5 * time.Second,
		TunnelUp: func() bool {
			iface, err := net.InterfaceByName(Interface)
			return err == nil && iface.Flags&net.FlagUp != 0
		},
	}
}

func (m *Manager) Requested(context.Context) (bool, error) {
	cfg, err := readConfig(m.ConfigPath)
	return cfg.Enabled, err
}

// Enable persists intent before enforcement. Failed enforcement leaves enabled
// intent for retry and reboot restore, and must be shown as enforcement-error.
func (m *Manager) Enable(ctx context.Context) error {
	return m.locked(ctx, func() error {
		cfg, err := readConfig(m.ConfigPath)
		if err != nil {
			return err
		}
		if cfg.Enabled {
			_, _, _, valid, inspectErr := m.inspect(ctx)
			if inspectErr == nil && valid {
				return nil
			}
		}
		if _, _, err := m.ownedTable(ctx); errors.Is(err, ErrOwnership) {
			return err
		}
		if _, err := m.ensureOwner(); err != nil {
			return err
		}
		if err := writeConfig(m.ConfigPath, Config{Version: 1, Enabled: true}); err != nil {
			return err
		}
		return m.apply(ctx, "", 0)
	})
}

// Disable is also the recovery operation for malformed configuration. Intent is
// durably disabled before table deletion, so a crash can only leave extra blocks.
func (m *Manager) Disable(ctx context.Context) error {
	return m.locked(ctx, func() error {
		if _, _, err := m.ownedTable(ctx); errors.Is(err, ErrOwnership) {
			return err
		}
		if err := writeConfig(m.ConfigPath, Config{Version: 1}); err != nil {
			return err
		}
		return m.remove(ctx)
	})
}

// Restore is the boot entry point. Corrupt intent installs a conservative block
// and still returns the configuration error. It never silently treats it as off.
func (m *Manager) Restore(ctx context.Context) error {
	return m.locked(ctx, func() error {
		cfg, err := readConfig(m.ConfigPath)
		if err != nil {
			return errors.Join(err, m.apply(ctx, "", 0))
		}
		if !cfg.Enabled {
			err := m.remove(ctx)
			if errors.Is(err, ErrUnavailable) {
				return nil
			}
			return err
		}
		return m.apply(ctx, "", 0)
	})
}

// Block revokes the bootstrap exception without changing requested mode. Call
// after disconnect and after a failed Up. Tunnel-interface traffic stays allowed.
func (m *Manager) Block(ctx context.Context) error {
	return m.locked(ctx, func() error {
		cfg, err := readConfig(m.ConfigPath)
		if err != nil {
			return errors.Join(err, m.apply(ctx, "", 0))
		}
		if !cfg.Enabled {
			return nil
		}
		return m.apply(ctx, "", 0)
	})
}

// SetEndpoint replaces the sole UDP bootstrap exception before backend Up.
// An invalid endpoint leaves the previous firewall transaction intact.
func (m *Manager) SetEndpoint(ctx context.Context, endpoint string, mark uint32) error {
	if mark == 0 {
		return errors.New("endpoint requires a nonzero WireGuard fwmark")
	}
	return m.locked(ctx, func() error {
		cfg, err := readConfig(m.ConfigPath)
		if err != nil {
			return errors.Join(err, m.apply(ctx, "", 0))
		}
		if !cfg.Enabled {
			return nil
		}
		parsed, err := parseEndpoint(endpoint)
		if err != nil {
			return err
		}
		return m.apply(ctx, parsed.String(), mark)
	})
}

func (m *Manager) Status(ctx context.Context) (Status, error) {
	s := Status{State: EnforcementError, BootProtection: "unverified", Limitations: []string{
		"Rules affect the current Linux network namespace; other distributions or containers sharing it may also be affected. Windows host protection is not claimed.",
		"WSL host DNS tunneling and host-proxied loopback traffic are unverified and may bypass distribution packet hooks.",
		"Boot protection is unsupported without an installed early-boot service and systemd; startup ordering requires live WSL verification.",
		"Connected means pvpn0 is up, not that a WireGuard handshake or packet delivery was verified.",
	}}
	err := m.locked(ctx, func() error {
		cfg, configErr := readConfig(m.ConfigPath)
		s.Requested, s.ConfigValid = cfg.Enabled, configErr == nil
		present, endpoint, mark, valid, inspectErr := m.inspect(ctx)
		s.EndpointMark = mark
		s.TablePresent, s.Endpoint, s.Enforced = present, endpoint, valid
		s.InspectionAvailable = inspectErr == nil
		if configErr == nil && !cfg.Enabled && errors.Is(inspectErr, ErrUnavailable) {
			s.State = Disabled
			s.Limitations = append(s.Limitations, "nftables is unavailable; requested mode is disabled, but any leftover table could not be inspected.")
			return nil
		}
		if err := errors.Join(configErr, inspectErr); err != nil {
			return err
		}
		if !cfg.Enabled {
			if present {
				return fmt.Errorf("%w: disabled intent but owned table remains; retry disable", ErrEnforcement)
			}
			s.State = Disabled
			return nil
		}
		if !valid {
			return fmt.Errorf("%w: requested protection is missing or has unexpected rules; run enable to repair", ErrEnforcement)
		}
		s.State = Blocked
		if m.TunnelUp != nil && m.TunnelUp() {
			s.State = Connected
		}
		return nil
	})
	return s, err
}

// ValidateEndpoint checks an exception before a caller enables enforcement.
// It performs no DNS lookup or state mutation.
func ValidateEndpoint(endpoint string, mark uint32) error {
	if mark == 0 {
		return errors.New("endpoint requires a nonzero WireGuard fwmark")
	}
	_, err := parseEndpoint(endpoint)
	return err
}

func parseEndpoint(endpoint string) (netip.AddrPort, error) {
	addr, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		host, _, splitErr := net.SplitHostPort(endpoint)
		if splitErr == nil && host != "" {
			if _, ipErr := netip.ParseAddr(host); ipErr != nil {
				return netip.AddrPort{}, fmt.Errorf("%w: resolve the hostname before enabling protection and use an IP:port literal", ErrPreResolutionRequired)
			}
		}
		return netip.AddrPort{}, fmt.Errorf("invalid endpoint IP:port: %w", err)
	}
	ip := addr.Addr().Unmap()
	if addr.Port() == 0 || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return netip.AddrPort{}, errors.New("endpoint must have an unscoped unicast IP and UDP port 1..65535")
	}
	return netip.AddrPortFrom(ip, addr.Port()), nil
}

func (m *Manager) timeout() time.Duration {
	if m.Timeout <= 0 {
		return 5 * time.Second
	}
	return m.Timeout
}

func (m *Manager) run(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, m.timeout())
	defer cancel()
	runner := m.Runner
	if runner == nil {
		runner = runNFT
	}
	out, err := runner(ctx, stdin, args...)
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: nft %v: %w: %s", ErrEnforcement, args, err, out)
	}
	return out, nil
}
