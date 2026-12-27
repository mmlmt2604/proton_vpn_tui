package vpn

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"proton_vpn_tui/internal/platform"
	"proton_vpn_tui/internal/vpn/netcfg"
)

type fakeKillSwitch struct {
	mu           sync.Mutex
	availableErr error
	inspectErr   error
	applyErr     error
	applyErrAt   int
	removeErr    error
	present      bool
	ownership    netcfg.KillSwitchOwnership
	policy       netcfg.KillSwitchPolicy
	valid        bool
	detail       string
	applyLog     []netcfg.KillSwitchPolicy
	removeLog    []string
}

func newFakeKillSwitch() *fakeKillSwitch {
	return &fakeKillSwitch{valid: true}
}

func (f *fakeKillSwitch) Available() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.availableErr
}

func (f *fakeKillSwitch) Apply(policy netcfg.KillSwitchPolicy) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.availableErr != nil {
		return f.availableErr
	}
	f.applyLog = append(f.applyLog, policy)
	if f.applyErrAt > 0 && len(f.applyLog) == f.applyErrAt {
		return f.applyErr
	}
	if f.applyErr != nil && f.applyErrAt == 0 {
		return f.applyErr
	}
	f.present = true
	f.ownership = netcfg.OwnershipOwned
	f.policy = policy
	f.valid = true
	f.detail = ""
	return nil
}

func (f *fakeKillSwitch) Inspect() (netcfg.KillSwitchInspection, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.availableErr != nil {
		return netcfg.KillSwitchInspection{}, f.availableErr
	}
	if f.inspectErr != nil {
		return netcfg.KillSwitchInspection{}, f.inspectErr
	}
	if !f.present {
		return netcfg.KillSwitchInspection{Present: false, Ownership: netcfg.OwnershipAbsent}, nil
	}
	return netcfg.KillSwitchInspection{
		Present:   true,
		Ownership: f.ownership,
		SessionID: f.policy.SessionID,
		Mode:      f.policy.Mode,
		Hook:      "output",
		Policy:    "drop",
		Interface: f.policy.Interface,
		IfIndex:   f.policy.InterfaceIndex,
		FwMark:    f.policy.FwMark,
		Peer:      f.policy.Peer,
		Valid:     f.valid,
		Detail:    f.detail,
	}, nil
}

func (f *fakeKillSwitch) Remove(expectedSessionID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.availableErr != nil {
		return f.availableErr
	}
	f.removeLog = append(f.removeLog, expectedSessionID)
	if f.removeErr != nil {
		return f.removeErr
	}
	if !f.present {
		return nil
	}
	if f.ownership != netcfg.OwnershipOwned {
		return netcfg.ErrForeignTableCollision
	}
	if expectedSessionID != "" && f.policy.SessionID != expectedSessionID {
		return netcfg.ErrSessionMismatch
	}
	f.present = false
	f.ownership = netcfg.OwnershipAbsent
	f.policy = netcfg.KillSwitchPolicy{}
	return nil
}

func strictConfig(endpoint string) WireGuardConfig {
	return WireGuardConfig{
		PrivateKey:    "SECRET-PRIVATE-KEY",
		PeerPublicKey: "PEER-PUBLIC-KEY",
		Endpoint:      endpoint,
		Addresses:     []string{"10.2.0.2/32"},
		DNS:           []string{"10.2.0.1"},
		AllowedIPs:    []string{"0.0.0.0/0"},
		MTU:           1420,
		FwMark:        0xca6c,
		ServerName:    "NL#1",
	}
}

func newStrictTestEngine(t *testing.T, b Backend, dns netcfg.DNSStrategy, ks netcfg.KillSwitch) (*Engine, string, string) {
	t.Helper()
	dir := t.TempDir()
	journal := filepath.Join(dir, "state.json")
	marker := filepath.Join(dir, "killswitch.json")
	e := NewEngineWithDeps(b, dns, journal)
	e.ConfigureKillSwitch(platform.Env{Kind: platform.EnvLinux}, ks, marker, func(string) (int, error) { return 7, nil })
	return e, journal, marker
}

func TestValidateStrictConfig(t *testing.T) {
	if peer, err := ValidateStrictConfig(strictConfig("203.0.113.10:51820")); err != nil || peer != netip.MustParseAddrPort("203.0.113.10:51820") {
		t.Fatalf("valid ipv4 config rejected: %v %v", peer, err)
	}
	dual := strictConfig("203.0.113.10:51820")
	dual.AllowedIPs = []string{"0.0.0.0/0", "::/0"}
	if _, err := ValidateStrictConfig(dual); err != nil {
		t.Fatalf("valid dual-stack config rejected: %v", err)
	}

	bad := []struct {
		name string
		cfg  WireGuardConfig
	}{
		{"hostname endpoint", strictConfig("nl1.protonvpn.net:51820")},
		{"ipv6 endpoint", strictConfig("[2001:db8::1]:51820")},
		{"split tunnel", WireGuardConfig{Endpoint: "203.0.113.10:51820", AllowedIPs: []string{"10.0.0.0/8"}}},
		{"ipv6 only allowedips", WireGuardConfig{Endpoint: "203.0.113.10:51820", AllowedIPs: []string{"::/0"}}},
		{"mixed split with default", WireGuardConfig{Endpoint: "203.0.113.10:51820", AllowedIPs: []string{"0.0.0.0/0", "192.168.1.0/24"}}},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ValidateStrictConfig(tt.cfg); err == nil {
				t.Fatalf("expected error for %s", tt.name)
			}
		})
	}
}

func TestEngine_StrictConnectSwitchAndDisconnectLifecycle(t *testing.T) {
	b := &fakeBackend{}
	dns := &fakeDNS{}
	ks := newFakeKillSwitch()
	e, _, markerPath := newStrictTestEngine(t, b, dns, ks)
	e.routeTable = func(start int) (int, error) {
		// Simulate mark/table collision forcing a different runtime mark.
		return start + 5, nil
	}

	// 1. Initial strict connect.
	cfg1 := strictConfig("203.0.113.10:51820")
	st, err := e.Connect(cfg1, ConnectOptions{Strict: true, OwnerUID: 1000})
	if err != nil {
		t.Fatalf("Connect(strict): %v", err)
	}
	if st.State != StateConnected || st.Protection != ProtectionArmed {
		t.Fatalf("status = %#v, want connected+armed", st)
	}
	if len(ks.applyLog) != 2 || ks.applyLog[0].Mode != netcfg.KillSwitchModeClosed || ks.applyLog[1].Mode != netcfg.KillSwitchModeTunnel {
		t.Fatalf("apply sequence = %#v, want closed then tunnel", ks.applyLog)
	}
	if ks.applyLog[1].FwMark != uint32(cfg1.FwMark+5) {
		t.Fatalf("tunnel policy fwmark = 0x%x, want selected 0x%x", ks.applyLog[1].FwMark, cfg1.FwMark+5)
	}
	// Verify marker stores no keys.
	markerData, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(markerData), cfg1.PrivateKey) || strings.Contains(string(markerData), cfg1.PeerPublicKey) {
		t.Fatalf("session marker leaked key material: %s", markerData)
	}

	// 2. Reject downgrade or legacy ops while armed.
	if _, err := e.Connect(cfg1, ConnectOptions{Strict: false, OwnerUID: 1000}); !errors.Is(err, ErrStrictActive) {
		t.Fatalf("downgrade error = %v, want ErrStrictActive", err)
	}
	if err := e.Up(cfg1); !errors.Is(err, ErrStrictActive) {
		t.Fatalf("legacy Up error = %v, want ErrStrictActive", err)
	}
	if err := e.Down(); !errors.Is(err, ErrStrictActive) {
		t.Fatalf("legacy Down error = %v, want ErrStrictActive", err)
	}

	// 3. Reject invalid profile before disturbing working connection.
	badCfg := strictConfig("bad-host.example:51820")
	if _, err := e.Connect(badCfg, ConnectOptions{Strict: true, OwnerUID: 1000}); err == nil {
		t.Fatal("expected error for hostname endpoint during switch")
	}
	if len(ks.applyLog) != 2 {
		t.Fatalf("firewall was mutated despite invalid replacement profile")
	}

	// 4. Switch to second server under closed block (never removing table).
	cfg2 := strictConfig("198.51.100.20:51820")
	cfg2.ServerName = "DE#2"
	st, err = e.Connect(cfg2, ConnectOptions{Strict: true, OwnerUID: 1000})
	if err != nil {
		t.Fatalf("switch Connect: %v", err)
	}
	if st.State != StateConnected || st.Protection != ProtectionArmed || st.Server != "DE#2" {
		t.Fatalf("switched status = %#v", st)
	}
	if len(ks.removeLog) != 0 {
		t.Fatalf("kill switch table was removed during switch: %v", ks.removeLog)
	}
	if len(ks.applyLog) != 4 || ks.applyLog[2].Mode != netcfg.KillSwitchModeClosed || ks.applyLog[3].Mode != netcfg.KillSwitchModeTunnel {
		t.Fatalf("switch apply sequence = %#v", ks.applyLog)
	}
	if ks.applyLog[3].Peer != netip.MustParseAddrPort("198.51.100.20:51820") {
		t.Fatalf("switched peer = %v", ks.applyLog[3].Peer)
	}

	// 5. Reject unauthorized UID disconnect; allow owner or root.
	if err := e.Disconnect(2000); !errors.Is(err, ErrUnauthorizedSessionOp) {
		t.Fatalf("unauthorized disconnect error = %v", err)
	}
	if err := e.Disconnect(1000); err != nil {
		t.Fatalf("Disconnect(1000): %v", err)
	}
	if len(ks.removeLog) != 1 || ks.present {
		t.Fatalf("table not removed on disconnect: removeLog=%v present=%v", ks.removeLog, ks.present)
	}
	if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("session marker still present after disconnect: %v", err)
	}
	// Duplicate disconnect is idempotent.
	if err := e.Disconnect(1000); err != nil {
		t.Fatalf("duplicate Disconnect: %v", err)
	}
	st, err = e.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.State != StateDisconnected || st.Protection != ProtectionStandard {
		t.Fatalf("post-disconnect status = %#v", st)
	}
}

func TestEngine_StrictConnectRetainsBlockOnSetupFailure(t *testing.T) {
	b := &fakeBackend{}
	dns := failingDNS{}
	ks := newFakeKillSwitch()
	e, _, _ := newStrictTestEngine(t, b, dns, ks)

	st, err := e.Connect(strictConfig("203.0.113.10:51820"), ConnectOptions{Strict: true, OwnerUID: 1000})
	if err == nil {
		t.Fatal("expected DNS failure")
	}
	if st.Protection != ProtectionBlocked {
		t.Fatalf("protection after failed setup = %q, want blocked", st.Protection)
	}
	if !ks.present || ks.policy.Mode != netcfg.KillSwitchModeClosed {
		t.Fatalf("expected closed policy retained, got present=%v mode=%q", ks.present, ks.policy.Mode)
	}
	// Disconnect cleans up cleanly even without an active tunnel.
	if err := e.Disconnect(1000); err != nil {
		t.Fatalf("Disconnect from blocked state: %v", err)
	}
	if ks.present {
		t.Fatal("table still present after explicit disconnect")
	}
}

func TestEngine_StrictInitialInstallFailureNeverClaimsConfirmed(t *testing.T) {
	ks := newFakeKillSwitch()
	ks.applyErr = errors.New("nft failed")
	e, _, markerPath := newStrictTestEngine(t, &fakeBackend{}, &fakeDNS{}, ks)

	_, err := e.Connect(strictConfig("203.0.113.10:51820"), ConnectOptions{Strict: true, OwnerUID: 1000})
	if err == nil || !strings.Contains(err.Error(), "never confirmed") {
		t.Fatalf("error = %v, want 'never confirmed'", err)
	}
	if _, statErr := os.Stat(markerPath); !os.IsNotExist(statErr) {
		t.Fatalf("marker should be removed when initial install failed with absent table")
	}
	st, err := e.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Protection != ProtectionStandard {
		t.Fatalf("protection = %q, want standard", st.Protection)
	}
}

func TestEngine_StrictUnsupportedOnWSL2(t *testing.T) {
	ks := newFakeKillSwitch()
	e, _, _ := newStrictTestEngine(t, &fakeBackend{}, &fakeDNS{}, ks)
	e.ConfigureKillSwitch(platform.Env{Kind: platform.EnvWSL2}, ks, "", nil)

	if _, err := e.Connect(strictConfig("203.0.113.10:51820"), ConnectOptions{Strict: true, OwnerUID: 1000}); !errors.Is(err, ErrStrictUnsupported) {
		t.Fatalf("WSL2 strict connect error = %v, want ErrStrictUnsupported", err)
	}
}

func TestEngine_DisconnectRetainsBlockOnCleanupFailureAndSucceedsOnRetry(t *testing.T) {
	b := &fakeBackend{}
	dns := &fakeDNS{}
	ks := newFakeKillSwitch()
	e, _, _ := newStrictTestEngine(t, b, dns, ks)

	if _, err := e.Connect(strictConfig("203.0.113.10:51820"), ConnectOptions{Strict: true, OwnerUID: 1000}); err != nil {
		t.Fatal(err)
	}
	dns.restoreErr = errors.New("resolv.conf busy")
	if err := e.Disconnect(1000); err == nil {
		t.Fatal("expected disconnect error on DNS restore failure")
	}
	// Block MUST remain active and table MUST NOT be deleted.
	if !ks.present || ks.policy.Mode != netcfg.KillSwitchModeClosed || len(ks.removeLog) != 0 {
		t.Fatalf("block not retained on cleanup failure: present=%v mode=%q removes=%v", ks.present, ks.policy.Mode, ks.removeLog)
	}
	st, err := e.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Protection != ProtectionBlocked {
		t.Fatalf("status protection = %q, want blocked", st.Protection)
	}

	// Retry succeeds once DNS is healthy.
	dns.restoreErr = nil
	if err := e.Disconnect(1000); err != nil {
		t.Fatalf("retry Disconnect failed: %v", err)
	}
	if ks.present {
		t.Fatal("table remained after successful retry")
	}
}

func TestEngine_StatusRemainsAvailableWhenStatsFailOrInterfaceDeleted(t *testing.T) {
	b := &fakeBackend{}
	ks := newFakeKillSwitch()
	ifIdx := 7
	var ifIdxErr error
	e, _, _ := newStrictTestEngine(t, b, &fakeDNS{}, ks)
	e.ConfigureKillSwitch(platform.Env{Kind: platform.EnvLinux}, ks, e.sessionPath, func(string) (int, error) {
		return ifIdx, ifIdxErr
	})

	if _, err := e.Connect(strictConfig("203.0.113.10:51820"), ConnectOptions{Strict: true, OwnerUID: 1000}); err != nil {
		t.Fatal(err)
	}

	// WireGuard stats error still returns Status with ProtectionBlocked.
	b.statsErr = errors.New("wg show failed")
	st, err := e.Status()
	if err != nil {
		t.Fatalf("Status should remain available when stats fail: %v", err)
	}
	if st.Protection != ProtectionBlocked || st.State != StateError {
		t.Fatalf("status on stats error = %#v, want error+blocked", st)
	}

	// Interface deletion also reports blocked (never armed).
	b.statsErr = nil
	ifIdxErr = errors.New("no such network interface")
	st, err = e.Status()
	if err != nil {
		t.Fatalf("Status should remain available when interface missing: %v", err)
	}
	if st.Protection != ProtectionBlocked {
		t.Fatalf("status on missing interface = %#v, want blocked", st)
	}
}

func TestEngine_ReconcileRecoveryTable(t *testing.T) {
	t.Run("active marker with matching table closes before tunnel cleanup and stays blocked", func(t *testing.T) {
		b := &fakeBackend{}
		dns := &fakeDNS{}
		ks := newFakeKillSwitch()
		e, journal, markerPath := newStrictTestEngine(t, b, dns, ks)
		if err := writeSessionMarkerAtomic(markerPath, SessionMarker{
			Version: 1, SessionID: "sess-recover-1", OwnerUID: 1000, Phase: PhaseActive,
		}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(journal, []byte(`{"version":2,"fwmark":51820,"ipv4":true,"leak_protection":true,"dns_intended":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		ks.present = true
		ks.ownership = netcfg.OwnershipOwned
		ks.policy = netcfg.KillSwitchPolicy{
			Mode: netcfg.KillSwitchModeTunnel, SessionID: "sess-recover-1",
			Interface: "pvpn0", InterfaceIndex: 7, FwMark: 51820,
			Peer: netip.MustParseAddrPort("203.0.113.10:51820"),
		}

		if err := e.ReconcileStaleState(); err != nil {
			t.Fatalf("ReconcileStaleState: %v", err)
		}
		if ks.policy.Mode != netcfg.KillSwitchModeClosed || !b.down {
			t.Fatalf("expected closed policy and backend down, got mode=%q down=%v", ks.policy.Mode, b.down)
		}
		st, _ := e.Status()
		if st.Protection != ProtectionBlocked {
			t.Fatalf("protection = %q, want blocked", st.Protection)
		}
	})

	t.Run("active marker with missing table reinstalls closed policy and reports gap", func(t *testing.T) {
		ks := newFakeKillSwitch()
		e, _, markerPath := newStrictTestEngine(t, &fakeBackend{}, &fakeDNS{}, ks)
		if err := writeSessionMarkerAtomic(markerPath, SessionMarker{
			Version: 1, SessionID: "sess-gap-1", OwnerUID: 1000, Phase: PhaseActive,
		}); err != nil {
			t.Fatal(err)
		}
		if err := e.ReconcileStaleState(); err != nil {
			t.Fatalf("ReconcileStaleState: %v", err)
		}
		if !ks.present || ks.policy.Mode != netcfg.KillSwitchModeClosed {
			t.Fatalf("closed policy not reinstalled on gap recovery")
		}
		st, _ := e.Status()
		if st.Protection != ProtectionBlocked || !strings.Contains(st.ProtectionDetail, "gap") {
			t.Fatalf("status = %#v, want blocked mentioning gap", st)
		}
	})

	t.Run("releasing marker with matching table finishes disconnect", func(t *testing.T) {
		ks := newFakeKillSwitch()
		e, _, markerPath := newStrictTestEngine(t, &fakeBackend{}, &fakeDNS{}, ks)
		if err := writeSessionMarkerAtomic(markerPath, SessionMarker{
			Version: 1, SessionID: "sess-rel-1", OwnerUID: 1000, Phase: PhaseReleasing,
		}); err != nil {
			t.Fatal(err)
		}
		ks.present = true
		ks.ownership = netcfg.OwnershipOwned
		ks.policy = netcfg.KillSwitchPolicy{Mode: netcfg.KillSwitchModeClosed, SessionID: "sess-rel-1"}

		if err := e.ReconcileStaleState(); err != nil {
			t.Fatalf("ReconcileStaleState: %v", err)
		}
		if ks.present {
			t.Fatal("table still present after releasing recovery")
		}
		if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
			t.Fatal("marker still present after releasing recovery")
		}
		st, _ := e.Status()
		if st.Protection != ProtectionStandard {
			t.Fatalf("protection = %q, want standard", st.Protection)
		}
	})

	t.Run("corrupt marker locks recovery and preserves rules", func(t *testing.T) {
		ks := newFakeKillSwitch()
		ks.present = true
		ks.ownership = netcfg.OwnershipOwned
		ks.policy = netcfg.KillSwitchPolicy{Mode: netcfg.KillSwitchModeClosed, SessionID: "sess-corrupt"}
		e, _, markerPath := newStrictTestEngine(t, &fakeBackend{}, &fakeDNS{}, ks)
		if err := os.WriteFile(markerPath, []byte(`{corrupt`), 0o600); err != nil {
			t.Fatal(err)
		}

		err := e.ReconcileStaleState()
		if !errors.Is(err, ErrRecoveryLocked) {
			t.Fatalf("ReconcileStaleState error = %v, want ErrRecoveryLocked", err)
		}
		if !ks.present || len(ks.removeLog) != 0 {
			t.Fatal("corrupt marker recovery must preserve existing rules")
		}
		if !e.NeedsRecoverySocket() {
			t.Fatal("helper should keep recovery socket open")
		}
		st, statusErr := e.Status()
		if statusErr != nil || st.Protection != ProtectionUnknown {
			t.Fatalf("status = %#v err=%v, want unknown", st, statusErr)
		}
		if _, err := e.Connect(strictConfig("203.0.113.10:51820"), ConnectOptions{Strict: true, OwnerUID: 0}); !errors.Is(err, ErrRecoveryLocked) {
			t.Fatalf("Connect while locked = %v, want ErrRecoveryLocked", err)
		}
	})

	t.Run("default mode without nftables recovers cleanly", func(t *testing.T) {
		ks := newFakeKillSwitch()
		ks.availableErr = netcfg.ErrKillSwitchUnavailable
		e, _, _ := newStrictTestEngine(t, &fakeBackend{}, &fakeDNS{}, ks)
		if err := e.ReconcileStaleState(); err != nil {
			t.Fatalf("standard reconcile without nftables failed: %v", err)
		}
		st, err := e.Status()
		if err != nil || st.Protection != ProtectionStandard {
			t.Fatalf("status = %#v err=%v", st, err)
		}
	})
}

func TestEngine_HandleShutdownPreservesStrictGuard(t *testing.T) {
	ks := newFakeKillSwitch()
	e, _, markerPath := newStrictTestEngine(t, &fakeBackend{}, &fakeDNS{}, ks)
	if _, err := e.Connect(strictConfig("203.0.113.10:51820"), ConnectOptions{Strict: true, OwnerUID: 1000}); err != nil {
		t.Fatal(err)
	}
	if err := e.HandleShutdown(); err != nil {
		t.Fatal(err)
	}
	if !ks.present || ks.policy.Mode != netcfg.KillSwitchModeClosed || len(ks.removeLog) != 0 {
		t.Fatalf("HandleShutdown released kill switch: present=%v mode=%q removes=%v", ks.present, ks.policy.Mode, ks.removeLog)
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("HandleShutdown deleted session marker: %v", err)
	}
}
