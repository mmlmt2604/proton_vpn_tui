package helper

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"

	"proton_vpn_tui/internal/platform"
	"proton_vpn_tui/internal/vpn"
	"proton_vpn_tui/internal/vpn/netcfg"
)

type stubKillSwitch struct {
	present bool
	policy  netcfg.KillSwitchPolicy
}

func (s *stubKillSwitch) Available() error { return nil }
func (s *stubKillSwitch) Apply(p netcfg.KillSwitchPolicy) error {
	s.present = true
	s.policy = p
	return nil
}
func (s *stubKillSwitch) Inspect() (netcfg.KillSwitchInspection, error) {
	if !s.present {
		return netcfg.KillSwitchInspection{Present: false, Ownership: netcfg.OwnershipAbsent}, nil
	}
	return netcfg.KillSwitchInspection{
		Present:   true,
		Ownership: netcfg.OwnershipOwned,
		SessionID: s.policy.SessionID,
		Mode:      s.policy.Mode,
		Hook:      "output",
		Policy:    "drop",
		Interface: s.policy.Interface,
		IfIndex:   s.policy.InterfaceIndex,
		FwMark:    s.policy.FwMark,
		Peer:      s.policy.Peer,
		Valid:     true,
	}, nil
}
func (s *stubKillSwitch) Remove(expected string) error {
	s.present = false
	s.policy = netcfg.KillSwitchPolicy{}
	return nil
}

// Use fakeStrictEngine for protocol-level helper tests.
type fakeStrictEngine struct {
	strictActive bool
	connectCalls int
	lastStrict   bool
	lastUID      int
	disconnects  int
	shutdowns    int
	downCalls    int
	status       vpn.ConnectionStatus
	connectErr   error
}

func (f *fakeStrictEngine) Up(vpn.WireGuardConfig) error { return nil }
func (f *fakeStrictEngine) Down() error                  { f.downCalls++; return nil }
func (f *fakeStrictEngine) Status() (vpn.ConnectionStatus, error) {
	return f.status, nil
}
func (f *fakeStrictEngine) ReconcileStaleState() error { return nil }
func (f *fakeStrictEngine) Connect(cfg vpn.WireGuardConfig, opts vpn.ConnectOptions) (vpn.ConnectionStatus, error) {
	f.connectCalls++
	f.lastStrict = opts.Strict
	f.lastUID = opts.OwnerUID
	if f.connectErr != nil {
		return f.status, f.connectErr
	}
	f.strictActive = opts.Strict
	prot := vpn.ProtectionStandard
	if opts.Strict {
		prot = vpn.ProtectionArmed
	}
	f.status = vpn.ConnectionStatus{
		State:      vpn.StateConnected,
		Protection: prot,
		Server:     cfg.ServerName,
	}
	return f.status, nil
}
func (f *fakeStrictEngine) Disconnect(uid int) error {
	f.disconnects++
	f.lastUID = uid
	f.strictActive = false
	f.status = vpn.ConnectionStatus{State: vpn.StateDisconnected, Protection: vpn.ProtectionStandard}
	return nil
}
func (f *fakeStrictEngine) HandleShutdown() error {
	f.shutdowns++
	if !f.strictActive {
		f.downCalls++
	}
	return nil
}
func (f *fakeStrictEngine) IsStrictActive() bool { return f.strictActive }

func TestServer_StrictEOFDoesNotReleaseAndRejectsLegacyMutators(t *testing.T) {
	eng := &fakeStrictEngine{}
	server, client := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- ServeConn(server, eng, 1000, 1000) }()

	h := NewClient(client)
	st, err := h.Connect(context.Background(), vpn.WireGuardConfig{
		Endpoint:   "203.0.113.10:51820",
		AllowedIPs: []string{"0.0.0.0/0"},
		ServerName: "NL#1",
	}, true)
	if err != nil {
		t.Fatalf("Connect(strict): %v", err)
	}
	if st.Protection != vpn.ProtectionArmed {
		t.Fatalf("protection = %q, want armed", st.Protection)
	}

	// Legacy mutating ops must be rejected while strict mode is active.
	if err := h.Up(context.Background(), vpn.WireGuardConfig{}); err == nil {
		t.Fatal("legacy Up should be rejected while strict is active")
	}
	if err := h.Down(context.Background()); err == nil {
		t.Fatal("legacy Down should be rejected while strict is active")
	}

	// Abort (EOF without detach) must NOT release strict session or call Down.
	_ = h.Abort()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if eng.downCalls != 0 || eng.disconnects != 0 || !eng.strictActive {
		t.Fatalf("strict session released on EOF: down=%d disconnects=%d strict=%v", eng.downCalls, eng.disconnects, eng.strictActive)
	}

	// Signal handling must call HandleShutdown and never release strict session.
	HandleSignal(eng)
	if eng.shutdowns != 1 || eng.downCalls != 0 || !eng.strictActive {
		t.Fatalf("HandleSignal disturbed strict session: shutdowns=%d down=%d strict=%v", eng.shutdowns, eng.downCalls, eng.strictActive)
	}

	// Explicit disconnect releases strict session.
	server2, client2 := net.Pipe()
	done2 := make(chan error, 1)
	go func() { done2 <- ServeConn(server2, eng, 1000, 1000) }()
	h2 := NewClient(client2)
	if err := h2.Disconnect(context.Background()); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	_ = h2.Close()
	if err := <-done2; err != nil {
		t.Fatal(err)
	}
	if eng.strictActive || eng.disconnects != 1 {
		t.Fatalf("explicit disconnect did not release session")
	}
}

func TestClient_StrictConnectFailsAgainstLegacyV1Helper(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	go func() {
		var req Request
		if err := ReadJSONLine(server, &req); err != nil {
			return
		}
		// Simulate an old v1 helper that omits Version and returns "unknown op".
		_ = WriteJSONLine(server, Response{ID: req.ID, OK: false, Err: "unknown op"})
	}()

	h := NewClient(client)
	defer h.Abort()

	_, err := h.Connect(context.Background(), vpn.WireGuardConfig{
		Endpoint:   "203.0.113.10:51820",
		AllowedIPs: []string{"0.0.0.0/0"},
	}, true)
	if !errors.Is(err, ErrLegacyHelper) {
		t.Fatalf("Connect(strict) against v1 helper error = %v, want ErrLegacyHelper", err)
	}
}

func TestClient_DisconnectFallsBackToLegacyV1Helper(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	gotDown := make(chan bool, 1)
	go func() {
		var req Request
		if err := ReadJSONLine(server, &req); err != nil {
			return
		}
		_ = WriteJSONLine(server, Response{ID: req.ID, OK: false, Err: "unknown op"})
		var req2 Request
		if err := ReadJSONLine(server, &req2); err != nil {
			return
		}
		gotDown <- req2.Op == "down"
		_ = WriteJSONLine(server, Response{ID: req2.ID, OK: true})
	}()

	h := NewClient(client)
	defer h.Abort()

	if err := h.Disconnect(context.Background()); err != nil {
		t.Fatalf("Disconnect fallback error = %v", err)
	}
	if !<-gotDown {
		t.Fatal("expected fallback to legacy down op")
	}
}

func TestRealEngine_ThroughHelperServerStrictFlow(t *testing.T) {
	dir := t.TempDir()
	ks := &stubKillSwitch{}
	eng := vpn.NewEngineWithDeps(nil, nil, filepath.Join(dir, "state.json"))
	eng.ConfigureKillSwitch(platform.Env{Kind: platform.EnvWSL2}, ks, filepath.Join(dir, "killswitch.json"), func(string) (int, error) { return 3, nil })

	server, client := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- ServeConn(server, eng, 1000, 1000) }()
	h := NewClient(client)
	_, err := h.Connect(context.Background(), vpn.WireGuardConfig{
		Endpoint:   "203.0.113.10:51820",
		AllowedIPs: []string{"0.0.0.0/0"},
	}, true)
	if err == nil {
		t.Fatal("expected WSL2 strict rejection through helper")
	}
	_ = h.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
