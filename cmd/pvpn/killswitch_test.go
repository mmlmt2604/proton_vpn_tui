package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proton_vpn_tui/internal/platform"
	"proton_vpn_tui/internal/tui"
	"proton_vpn_tui/internal/vpn"
)

func TestResolveStrictEndpoint(t *testing.T) {
	got, err := resolveStrictEndpoint(context.Background(), "203.0.113.10:51820", nil)
	if err != nil || got != "203.0.113.10:51820" {
		t.Fatalf("numeric IPv4 = %q err=%v", got, err)
	}

	got, err = resolveStrictEndpoint(context.Background(), "nl1.example.test:51820", func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("2001:db8::1"), net.ParseIP("198.51.100.42")}, nil
	})
	if err != nil || got != "198.51.100.42:51820" {
		t.Fatalf("hostname lookup = %q err=%v", got, err)
	}

	if _, err := resolveStrictEndpoint(context.Background(), "[2001:db8::1]:51820", nil); err == nil {
		t.Fatal("expected IPv6 literal rejection")
	}

	if _, err := resolveStrictEndpoint(context.Background(), "ipv6only.example.test:51820", func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("2001:db8::1")}, nil
	}); err == nil {
		t.Fatal("expected IPv6-only hostname rejection")
	}
}

func TestValidateStrictEnvironment(t *testing.T) {
	okLookPath := func(name string) (string, error) { return "/usr/sbin/" + name, nil }
	missingNFT := func(name string) (string, error) { return "", errors.New("not found") }

	if err := validateStrictEnvironment(platform.Env{Kind: platform.EnvLinux}, okLookPath); err != nil {
		t.Fatalf("native Linux with nft rejected: %v", err)
	}
	if err := validateStrictEnvironment(platform.Env{Kind: platform.EnvWSL2}, okLookPath); err == nil {
		t.Fatal("expected WSL2 rejection")
	}
	if err := validateStrictEnvironment(platform.Env{Kind: platform.EnvLinux}, missingNFT); err == nil {
		t.Fatal("expected missing nft rejection")
	}
}

func TestRunTuiKillSwitchFlagValidationAndDefaultWithoutNFT(t *testing.T) {
	missingNFT := func(string) (string, error) { return "", errors.New("nft missing") }
	okNFT := func(string) (string, error) { return "/usr/sbin/nft", nil }

	t.Run("default mode works without nftables", func(t *testing.T) {
		var gotDeps tui.Deps
		rt := tuiRuntime{
			Detect:    func() (platform.Env, error) { return supportedTestEnv(), nil },
			LookPath:  missingNFT,
			Preflight: func(context.Context, io.Writer) error { return nil },
			Run:       func(d tui.Deps) error { gotDeps = d; return nil },
		}
		if code := runTuiWithRuntime(nil, &bytes.Buffer{}, rt); code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		if gotDeps.StrictKillSwitch {
			t.Fatal("StrictKillSwitch should be false by default")
		}
	})

	t.Run("strict mode fails explicitly without nftables", func(t *testing.T) {
		var out bytes.Buffer
		rt := tuiRuntime{
			Detect:    func() (platform.Env, error) { return supportedTestEnv(), nil },
			LookPath:  missingNFT,
			Preflight: func(context.Context, io.Writer) error { t.Fatal("preflight should not run"); return nil },
			Run:       func(tui.Deps) error { t.Fatal("run should not execute"); return nil },
		}
		if code := runTuiWithRuntime([]string{"--kill-switch"}, &out, rt); code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if !strings.Contains(out.String(), "nft") {
			t.Fatalf("output %q does not mention nft", out.String())
		}
	})

	t.Run("strict mode fails explicitly on WSL2", func(t *testing.T) {
		var out bytes.Buffer
		rt := tuiRuntime{
			Detect:    func() (platform.Env, error) { return platform.Env{Kind: platform.EnvWSL2, KernelWG: true}, nil },
			LookPath:  okNFT,
			Preflight: func(context.Context, io.Writer) error { t.Fatal("preflight should not run"); return nil },
			Run:       func(tui.Deps) error { t.Fatal("run should not execute"); return nil },
		}
		if code := runTuiWithRuntime([]string{"--kill-switch"}, &out, rt); code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if !strings.Contains(out.String(), "native Linux") {
			t.Fatalf("output %q does not explain native Linux requirement", out.String())
		}
	})

	t.Run("strict mode prints warning and sets Deps.StrictKillSwitch", func(t *testing.T) {
		var out bytes.Buffer
		var gotDeps tui.Deps
		rt := tuiRuntime{
			Detect:    func() (platform.Env, error) { return supportedTestEnv(), nil },
			LookPath:  okNFT,
			Preflight: func(context.Context, io.Writer) error { return nil },
			Run:       func(d tui.Deps) error { gotDeps = d; return nil },
		}
		if code := runTuiWithRuntime([]string{"--kill-switch"}, &out, rt); code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		if !gotDeps.StrictKillSwitch {
			t.Fatal("Deps.StrictKillSwitch was not enabled")
		}
		if !strings.Contains(out.String(), "precede protection") {
			t.Fatalf("pre-activation warning missing: %q", out.String())
		}
	})
}

type fakeStrictOwnedTunnel struct {
	connectCalls    int
	disconnectCalls int
	closed          bool
	lastCfg         vpn.WireGuardConfig
	lastStrict      bool
	connectStatus   vpn.ConnectionStatus
	connectErr      error
	disconnectErr   error
}

func (f *fakeStrictOwnedTunnel) Connect(_ context.Context, cfg vpn.WireGuardConfig, strict bool) (vpn.ConnectionStatus, error) {
	f.connectCalls++
	f.lastCfg = cfg
	f.lastStrict = strict
	return f.connectStatus, f.connectErr
}
func (f *fakeStrictOwnedTunnel) Disconnect(context.Context) error {
	f.disconnectCalls++
	return f.disconnectErr
}
func (f *fakeStrictOwnedTunnel) Close() error { f.closed = true; return nil }
func (f *fakeStrictOwnedTunnel) Status(context.Context) (vpn.ConnectionStatus, error) {
	return f.connectStatus, nil
}
func (f *fakeStrictOwnedTunnel) Down(context.Context) error                { return errors.New("unexpected legacy Down") }
func (f *fakeStrictOwnedTunnel) Up(context.Context, vpn.WireGuardConfig) error { return errors.New("unexpected legacy Up") }
func (f *fakeStrictOwnedTunnel) Abort() error                              { return errors.New("unexpected Abort") }

func TestConnectStrictOwnedTunnelUsesSingleConnectRPC(t *testing.T) {
	tunnel := &fakeStrictOwnedTunnel{
		connectStatus: vpn.ConnectionStatus{
			State:      vpn.StateConnected,
			Protection: vpn.ProtectionArmed,
			Server:     "NL#1",
		},
	}
	st, err := connectStrictOwnedTunnel(context.Background(), vpn.WireGuardConfig{
		Endpoint:   "203.0.113.10:51820",
		AllowedIPs: []string{"0.0.0.0/0"},
	}, tunnel)
	if err != nil {
		t.Fatal(err)
	}
	if tunnel.connectCalls != 1 || !tunnel.lastStrict || !tunnel.closed || st.Protection != vpn.ProtectionArmed {
		t.Fatalf("unexpected strict connect behavior: calls=%d strict=%v closed=%v status=%#v",
			tunnel.connectCalls, tunnel.lastStrict, tunnel.closed, st)
	}
}

func TestRunDisconnectRestartsMissingHelperViaEnsure(t *testing.T) {
	ensured := &fakeStrictOwnedTunnel{}
	var out bytes.Buffer
	code := runDisconnectWithOps(nil, &out, disconnectHelperOps{
		Dial: func(context.Context) (ownedTunnel, error) {
			return nil, errors.New("helper not running")
		},
		Ensure: func(context.Context) (ownedTunnel, error) {
			return ensured, nil
		},
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (%s)", code, out.String())
	}
	if ensured.disconnectCalls != 1 || !ensured.closed {
		t.Fatalf("Ensure client not disconnected/closed: calls=%d closed=%v", ensured.disconnectCalls, ensured.closed)
	}
}

func TestRunStatusReportsFailureOnLostHelperContactOrUnknownProtection(t *testing.T) {
	t.Run("marker present without running helper fails with Protection unknown", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "killswitch.json")
		if err := os.WriteFile(marker, []byte(`{"version":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		code := runStatusWithOps(nil, &out, statusHelperOps{
			Dial:       func(context.Context) (ownedTunnel, error) { return nil, errors.New("no socket") },
			MarkerPath: marker,
		})
		if code != 1 || !strings.Contains(out.String(), "Protection unknown") {
			t.Fatalf("code=%d out=%q, want 1 + Protection unknown", code, out.String())
		}
	})

	t.Run("helper status returning ProtectionUnknown fails with exit 1", func(t *testing.T) {
		var out bytes.Buffer
		code := runStatusWithOps(nil, &out, statusHelperOps{
			Dial: func(context.Context) (ownedTunnel, error) {
				return &fakeStrictOwnedTunnel{
					connectStatus: vpn.ConnectionStatus{
						State:            vpn.StateError,
						Protection:       vpn.ProtectionUnknown,
						ProtectionDetail: "corrupt marker",
					},
				}, nil
			},
		})
		if code != 1 || !strings.Contains(out.String(), "Protection unknown") {
			t.Fatalf("code=%d out=%q, want 1 + Protection unknown", code, out.String())
		}
	})
}

func TestDoctorIncludesNFTAvailability(t *testing.T) {
	var out bytes.Buffer
	code := runDoctor(nil, &out)
	if code != 0 {
		t.Fatalf("doctor exit code = %d: %s", code, out.String())
	}
	var report map[string]any
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("decode doctor JSON: %v\n%s", err, out.String())
	}
	tools, ok := report["tools"].(map[string]any)
	if !ok {
		t.Fatalf("missing tools map in doctor report: %#v", report)
	}
	if _, hasNFT := tools["nft"]; !hasNFT {
		t.Fatalf("doctor tools missing nft entry: %#v", tools)
	}
	if _, hasSupported := report["strict_kill_switch_supported"]; !hasSupported {
		t.Fatalf("doctor report missing strict_kill_switch_supported: %#v", report)
	}
}
