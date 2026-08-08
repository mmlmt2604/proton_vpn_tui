package vpn

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proton_vpn_tui/internal/vpn/netcfg"
)

func testConfig() WireGuardConfig {
	return WireGuardConfig{
		PrivateKey:          "priv",
		Addresses:           []string{"10.2.0.2/32"},
		DNS:                 []string{"10.2.0.1"},
		PeerPublicKey:       "peer",
		Endpoint:            "203.0.113.10:51820",
		AllowedIPs:          []string{"0.0.0.0/0"},
		MTU:                 1420,
		FwMark:              0xca6c,
		PersistentKeepalive: 25,
	}
}

// stubNetcfg routes netcfg.Run into the same fake command log.
func stubNetcfg(t *testing.T, log *[]string, fail func(string) error) {
	t.Helper()
	orig := netcfg.Run
	netcfg.Run = func(name string, args ...string) ([]byte, error) {
		cmd := name + " " + strings.Join(args, " ")
		*log = append(*log, cmd)
		if fail != nil {
			if err := fail(cmd); err != nil {
				return []byte("boom"), err
			}
		}
		return nil, nil
	}
	t.Cleanup(func() { netcfg.Run = orig })
}

func stubNetcfgResponses(t *testing.T, log *[]string, respond func(string) ([]byte, error)) {
	t.Helper()
	orig := netcfg.Run
	netcfg.Run = func(name string, args ...string) ([]byte, error) {
		cmd := name + " " + strings.Join(args, " ")
		*log = append(*log, cmd)
		return respond(cmd)
	}
	t.Cleanup(func() { netcfg.Run = orig })
}

func fakeRunner(log *[]string, fail func(string) error) Runner {
	return func(name string, args ...string) ([]byte, error) {
		cmd := name + " " + strings.Join(args, " ")
		*log = append(*log, cmd)
		if fail != nil {
			if err := fail(cmd); err != nil {
				return []byte("boom"), err
			}
		}
		return nil, nil
	}
}

func TestKernelBackend_UpSequence(t *testing.T) {
	var log []string
	stubNetcfg(t, &log, nil)
	b := newKernelBackend(fakeRunner(&log, nil))
	if err := b.Up(testConfig()); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"modprobe wireguard",
		"ip link del dev pvpn0",
		"ip link add pvpn0 type wireguard",
		"wg setconf pvpn0 ",
		"ip -4 address add 10.2.0.2/32 dev pvpn0",
		"ip link set mtu 1420 up dev pvpn0",
		"ip -4 route add unreachable default table 51820 metric 42760",
		"ip -4 rule add not fwmark 51820 table 51820 pref 5210",
		"ip -4 rule add table main suppress_prefixlength 0 pref 5200",
		"ip -4 route add default dev pvpn0 table 51820",
		"ip -6 rule add unreachable pref 5210",
		"ip -6 rule add table main suppress_prefixlength 0 pref 5200",
	}
	if len(log) != len(want) {
		t.Fatalf("got %d commands %q, want %d", len(log), log, len(want))
	}
	for i, w := range want {
		if !strings.HasPrefix(log[i], w) {
			t.Fatalf("command %d = %q, want prefix %q", i, log[i], w)
		}
	}
}

func TestKernelBackend_DualStack(t *testing.T) {
	var log []string
	stubNetcfg(t, &log, nil)
	cfg := testConfig()
	cfg.Addresses = []string{"10.2.0.2/32", "2a07:b944::2/128"}
	cfg.AllowedIPs = []string{"0.0.0.0/0", "::/0"}
	b := newKernelBackend(fakeRunner(&log, nil))
	if err := b.Up(cfg); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"modprobe wireguard",
		"ip link del dev pvpn0",
		"ip link add pvpn0 type wireguard",
		"wg setconf pvpn0 ",
		"ip -4 address add 10.2.0.2/32 dev pvpn0",
		"ip -6 address add 2a07:b944::2/128 dev pvpn0",
		"ip link set mtu 1420 up dev pvpn0",
		"ip -4 route add unreachable default table 51820 metric 42760",
		"ip -4 rule add not fwmark 51820 table 51820 pref 5210",
		"ip -4 rule add table main suppress_prefixlength 0 pref 5200",
		"ip -4 route add default dev pvpn0 table 51820",
		"ip -6 route add unreachable default table 51820 metric 42760",
		"ip -6 rule add not fwmark 51820 table 51820 pref 5210",
		"ip -6 rule add table main suppress_prefixlength 0 pref 5200",
		"ip -6 route add default dev pvpn0 table 51820",
	}
	if len(log) != len(want) {
		t.Fatalf("got %d commands %q, want %d", len(log), log, len(want))
	}
	for i, w := range want {
		if !strings.HasPrefix(log[i], w) {
			t.Fatalf("command %d = %q, want prefix %q", i, log[i], w)
		}
	}
}

func TestKernelBackend_UpFailureDeletesLink(t *testing.T) {
	var log []string
	stubNetcfg(t, &log, nil)
	b := newKernelBackend(fakeRunner(&log, func(cmd string) error {
		if strings.HasPrefix(cmd, "wg setconf") {
			return errors.New("wg failed")
		}
		return nil
	}))
	if err := b.Up(testConfig()); err == nil {
		t.Fatal("expected error")
	}
	if last := log[len(log)-1]; last != "ip link del dev pvpn0" {
		t.Fatalf("last command = %q, want link cleanup", last)
	}
}

func TestUserspaceBackend_UpStartsWireguardGo(t *testing.T) {
	var log []string
	stubNetcfg(t, &log, nil)
	b := newUserspaceBackend(fakeRunner(&log, nil))
	if err := b.Up(testConfig()); err != nil {
		t.Fatal(err)
	}
	if log[0] != "ip link del dev pvpn0" {
		t.Fatalf("first command = %q, want stale cleanup", log[0])
	}
	if log[1] != "wireguard-go pvpn0" {
		t.Fatalf("second command = %q", log[1])
	}
}

func TestBackend_DownRestoresRoutesAndDeletesLink(t *testing.T) {
	var log []string
	stubNetcfg(t, &log, nil)
	b := newKernelBackend(fakeRunner(&log, nil))
	b.SetCleanupConfig(51820, true, true, true)
	if err := b.Down(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ip -4 route del default dev pvpn0 table 51820",
		"ip -4 rule del table main suppress_prefixlength 0 pref 5200",
		"ip -4 rule del not fwmark 51820 table 51820 pref 5210",
		"ip -4 route del unreachable default table 51820 metric 42760",
		"ip -6 route del default dev pvpn0 table 51820",
		"ip -6 rule del table main suppress_prefixlength 0 pref 5200",
		"ip -6 rule del not fwmark 51820 table 51820 pref 5210",
		"ip -6 route del unreachable default table 51820 metric 42760",
		"ip link del dev pvpn0",
	}
	if len(log) != len(want) {
		t.Fatalf("got %q", log)
	}
	for i, w := range want {
		if log[i] != w {
			t.Fatalf("command %d = %q, want %q", i, log[i], w)
		}
	}
}

func TestBackend_DownTreatsMissingRoutesAndInterfaceAsIdempotent(t *testing.T) {
	missingErr := errors.New("exit status 2")
	var log []string
	stubNetcfgResponses(t, &log, func(string) ([]byte, error) {
		return []byte("RTNETLINK answers: No such file or directory"), missingErr
	})
	b := newKernelBackend(func(name string, args ...string) ([]byte, error) {
		log = append(log, name+" "+strings.Join(args, " "))
		return []byte(`Cannot find device "pvpn0"`), missingErr
	})
	b.SetCleanupConfig(51820, true, true, true)

	if err := b.Down(); err != nil {
		t.Fatalf("Down missing-state error = %v, want nil", err)
	}
	if len(log) != 9 {
		t.Fatalf("cleanup calls = %d, want 9: %q", len(log), log)
	}
}

func TestBackend_DownJoinsRouteAndLinkErrorsAfterAllAttempts(t *testing.T) {
	routeErr := errors.New("route cleanup failed")
	linkErr := errors.New("link cleanup failed")
	missingErr := errors.New("exit status 2")
	var log []string
	stubNetcfgResponses(t, &log, func(cmd string) ([]byte, error) {
		if cmd == "ip -4 rule del not fwmark 51820 table 51820 pref 5210" {
			return []byte("operation not permitted"), routeErr
		}
		return []byte("RTNETLINK answers: No such file or directory"), missingErr
	})
	b := newKernelBackend(func(name string, args ...string) ([]byte, error) {
		log = append(log, name+" "+strings.Join(args, " "))
		return []byte("operation not permitted"), linkErr
	})
	b.SetCleanupConfig(51820, true, true, true)

	err := b.Down()
	if !errors.Is(err, routeErr) || !errors.Is(err, linkErr) {
		t.Fatalf("Down error = %v, want joined route and link errors", err)
	}
	if len(log) != 9 {
		t.Fatalf("cleanup calls = %d, want 9: %q", len(log), log)
	}
}

func TestEngine_PartialUpCleanupMissingInterfaceConverges(t *testing.T) {
	applyErr := errors.New("route apply failed")
	missingErr := errors.New("exit status 2")
	var log []string
	stubNetcfgResponses(t, &log, func(cmd string) ([]byte, error) {
		if strings.Contains(cmd, "route add default dev") {
			return []byte("route rejected"), applyErr
		}
		if strings.Contains(cmd, " add ") {
			return nil, nil
		}
		return []byte("RTNETLINK answers: No such file or directory"), missingErr
	})
	linkDeletes := 0
	b := newKernelBackend(func(name string, args ...string) ([]byte, error) {
		cmd := name + " " + strings.Join(args, " ")
		log = append(log, cmd)
		if cmd == "ip link del dev pvpn0" {
			linkDeletes++
			if linkDeletes == 1 || linkDeletes == 3 {
				return []byte(`Cannot find device "pvpn0"`), missingErr
			}
		}
		return nil, nil
	})
	journal := filepath.Join(t.TempDir(), "state.json")
	e := NewEngineWithDeps(b, okDNS{}, journal)

	if err := e.Up(testConfig()); !errors.Is(err, applyErr) {
		t.Fatalf("Up error = %v, want %v", err, applyErr)
	}
	if err := e.Down(); err != nil {
		t.Fatalf("Down after partial Up = %v, want idempotent cleanup", err)
	}
	status, err := e.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status.State != StateDisconnected {
		t.Fatalf("state = %v, want disconnected", status.State)
	}
	if _, err := os.Stat(journal); !os.IsNotExist(err) {
		t.Fatalf("journal remains after successful cleanup: %v", err)
	}
	if linkDeletes != 3 {
		t.Fatalf("link delete calls = %d, want 3", linkDeletes)
	}
}

func TestEngine_PartialUpGenuineCleanupFailureRetainsRecoveryState(t *testing.T) {
	applyErr := errors.New("route apply failed")
	cleanupErr := errors.New("route cleanup failed")
	missingErr := errors.New("exit status 2")
	var log []string
	stubNetcfgResponses(t, &log, func(cmd string) ([]byte, error) {
		switch {
		case strings.Contains(cmd, "route add default dev"):
			return []byte("route rejected"), applyErr
		case strings.Contains(cmd, " add "):
			return nil, nil
		case cmd == "ip -4 route del default dev pvpn0 table 51820":
			return []byte("operation not permitted"), cleanupErr
		default:
			return []byte("RTNETLINK answers: No such file or directory"), missingErr
		}
	})
	linkDeletes := 0
	b := newKernelBackend(func(name string, args ...string) ([]byte, error) {
		cmd := name + " " + strings.Join(args, " ")
		log = append(log, cmd)
		if cmd == "ip link del dev pvpn0" {
			linkDeletes++
			if linkDeletes == 1 || linkDeletes == 3 {
				return []byte(`Cannot find device "pvpn0"`), missingErr
			}
		}
		return nil, nil
	})
	journal := filepath.Join(t.TempDir(), "state.json")
	e := NewEngineWithDeps(b, okDNS{}, journal)

	if err := e.Up(testConfig()); !errors.Is(err, applyErr) {
		t.Fatalf("Up error = %v, want %v", err, applyErr)
	}
	if err := e.Down(); !errors.Is(err, cleanupErr) {
		t.Fatalf("Down error = %v, want cleanup failure %v", err, cleanupErr)
	}
	status, err := e.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status.State != StateError || !strings.Contains(status.Err, cleanupErr.Error()) {
		t.Fatalf("status = %#v, want retained cleanup error", status)
	}
	if _, err := os.Stat(journal); err != nil {
		t.Fatalf("journal not retained: %v", err)
	}
}

func TestParseStats(t *testing.T) {
	run := func(name string, args ...string) ([]byte, error) {
		switch args[len(args)-1] {
		case "transfer":
			return []byte("peerkey\t123\t456\n"), nil
		case "latest-handshakes":
			return []byte("peerkey\t1700000000\n"), nil
		}
		return nil, errors.New("unexpected")
	}
	rx, tx, hs, err := parseStats(run, "pvpn0")
	if err != nil {
		t.Fatal(err)
	}
	if rx != 123 || tx != 456 {
		t.Fatalf("rx=%d tx=%d", rx, tx)
	}
	if !hs.Equal(time.Unix(1700000000, 0)) {
		t.Fatalf("handshake = %v", hs)
	}
}

func TestRenderSetConf(t *testing.T) {
	cfg := testConfig()
	cfg.PersistentKeepalive = 21
	got := RenderSetConf(cfg)
	for _, want := range []string{
		"PrivateKey = priv",
		"FwMark = 51820",
		"PublicKey = peer",
		"AllowedIPs = 0.0.0.0/0",
		"Endpoint = 203.0.113.10:51820",
		"PersistentKeepalive = 21",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}
}
