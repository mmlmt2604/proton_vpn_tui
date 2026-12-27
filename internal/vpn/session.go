package vpn

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"proton_vpn_tui/internal/vpn/netcfg"
)

type ProtectionState string

const (
	ProtectionStandard ProtectionState = "standard"
	ProtectionArmed    ProtectionState = "armed"
	ProtectionBlocked  ProtectionState = "blocked"
	ProtectionUnknown  ProtectionState = "unknown"
)

func (p ProtectionState) Normalized() ProtectionState {
	if p == "" {
		return ProtectionStandard
	}
	return p
}

func (p ProtectionState) IsStrict() bool {
	switch p {
	case ProtectionArmed, ProtectionBlocked, ProtectionUnknown:
		return true
	default:
		return false
	}
}

type ConnectOptions struct {
	Strict   bool `json:"strict,omitempty"`
	OwnerUID int  `json:"owner_uid,omitempty"`
}

const (
	DefaultSessionMarkerPath = "/run/pvpn/killswitch.json"
	sessionMarkerVersion     = 1
)

type SessionPhase string

const (
	PhaseInstalling SessionPhase = "installing"
	PhaseActive     SessionPhase = "active"
	PhaseReleasing  SessionPhase = "releasing"
)

// SessionMarker records strict kill-switch session identity and lifecycle
// phase in a root-only file separate from the tunnel recovery journal. It
// intentionally stores no cryptographic keys.
type SessionMarker struct {
	Version   int          `json:"version"`
	SessionID string       `json:"session_id"`
	OwnerUID  int          `json:"owner_uid"`
	Phase     SessionPhase `json:"phase"`
}

const AdminRecoveryGuidance = "inspect live rules with `sudo nft list table inet pvpn`; if owned by pvpn, remove them with `sudo nft delete table inet pvpn` and remove `/run/pvpn/killswitch.json` before restarting the helper"

var (
	ErrStrictUnsupported     = errors.New("strict kill switch is only supported on native Linux")
	ErrStrictActive          = errors.New("strict kill switch session is active")
	ErrRecoveryLocked        = errors.New("kill switch protection state is unknown and requires recovery")
	ErrUnauthorizedSessionOp = errors.New("only the controlling user or root may modify the strict kill switch session")
)

func (m SessionMarker) Validate() error {
	if m.Version != sessionMarkerVersion {
		return fmt.Errorf("unsupported kill switch session marker version %d", m.Version)
	}
	if strings.TrimSpace(m.SessionID) == "" || len(m.SessionID) < 4 || len(m.SessionID) > 64 {
		return fmt.Errorf("invalid kill switch session id %q", m.SessionID)
	}
	if m.OwnerUID < 0 {
		return fmt.Errorf("invalid kill switch owner uid %d", m.OwnerUID)
	}
	switch m.Phase {
	case PhaseInstalling, PhaseActive, PhaseReleasing:
		return nil
	default:
		return fmt.Errorf("invalid kill switch session phase %q", m.Phase)
	}
}

func defaultNewSessionID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate kill switch session id: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}

// ValidateStrictConfig verifies that cfg satisfies the first-release strict
// kill-switch prerequisites: a numeric IPv4 peer endpoint with nonzero port
// and a full IPv4 default route (with optional full IPv6 default route, and
// no split-tunnel-only prefixes).
func ValidateStrictConfig(cfg WireGuardConfig) (netip.AddrPort, error) {
	peer, err := netip.ParseAddrPort(strings.TrimSpace(cfg.Endpoint))
	if err != nil || !peer.IsValid() || !peer.Addr().Is4() || peer.Addr().IsUnspecified() || peer.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("strict kill switch requires a resolved numeric IPv4 endpoint host:port, got %q", cfg.Endpoint)
	}
	if len(cfg.AllowedIPs) == 0 {
		return netip.AddrPort{}, errors.New("strict kill switch requires AllowedIPs with 0.0.0.0/0")
	}
	hasV4Default := false
	for _, raw := range cfg.AllowedIPs {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("invalid AllowedIPs prefix %q: %w", raw, err)
		}
		if p.Bits() != 0 {
			return netip.AddrPort{}, fmt.Errorf("strict kill switch rejects split-tunnel AllowedIPs entry %q", raw)
		}
		if p.Addr().Is4() {
			hasV4Default = true
		}
	}
	if !hasV4Default {
		return netip.AddrPort{}, errors.New("strict kill switch requires a full IPv4 default (0.0.0.0/0) in AllowedIPs")
	}
	return peer, nil
}

func readSessionMarker(path string) (SessionMarker, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return SessionMarker{}, false, nil
	}
	if err != nil {
		return SessionMarker{}, true, fmt.Errorf("read kill switch session marker: %w", err)
	}
	var marker SessionMarker
	if err := json.Unmarshal(data, &marker); err != nil {
		return SessionMarker{}, true, fmt.Errorf("decode kill switch session marker: %w", err)
	}
	if err := marker.Validate(); err != nil {
		return SessionMarker{}, true, err
	}
	return marker, true, nil
}

func writeSessionMarkerAtomic(path string, marker SessionMarker) error {
	if err := marker.Validate(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(marker)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".killswitch-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func removeSessionMarker(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove kill switch session marker: %w", err)
	}
	return nil
}

func authorizeSessionUID(callerUID, ownerUID int) error {
	if callerUID == 0 || callerUID == ownerUID {
		return nil
	}
	return fmt.Errorf("%w (caller uid %d, owner uid %d)", ErrUnauthorizedSessionOp, callerUID, ownerUID)
}

func inspectKillSwitchSafe(ks netcfg.KillSwitch) (netcfg.KillSwitchInspection, bool, error) {
	if ks == nil {
		return netcfg.KillSwitchInspection{}, false, nil
	}
	if err := ks.Available(); err != nil {
		return netcfg.KillSwitchInspection{}, false, err
	}
	insp, err := ks.Inspect()
	return insp, true, err
}
