package netcfg

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func stubRun(t *testing.T, fail func(string) error) *[]string {
	t.Helper()
	var log []string
	orig := Run
	Run = func(name string, args ...string) ([]byte, error) {
		cmd := name + " " + strings.Join(args, " ")
		log = append(log, cmd)
		if fail != nil {
			if err := fail(cmd); err != nil {
				return []byte("boom"), err
			}
		}
		return nil, nil
	}
	t.Cleanup(func() { Run = orig })
	return &log
}

func TestApplyRoutes_RunsPlan(t *testing.T) {
	log := stubRun(t, nil)
	if err := ApplyRoutes("pvpn0", 51820, []string{"0.0.0.0/0"}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ip -4 route add unreachable default table 51820 metric 42760",
		"ip -4 rule add not fwmark 51820 table 51820 pref 5210",
		"ip -4 rule add table main suppress_prefixlength 0 pref 5200",
		"ip -4 route add default dev pvpn0 table 51820",
		"ip -6 rule add unreachable pref 5210",
		"ip -6 rule add table main suppress_prefixlength 0 pref 5200",
	}
	if len(*log) != len(want) {
		t.Fatalf("got %q", *log)
	}
	for i, w := range want {
		if (*log)[i] != w {
			t.Fatalf("command %d = %q, want %q", i, (*log)[i], w)
		}
	}
}

func TestApplyRoutes_PropagatesError(t *testing.T) {
	stubRun(t, func(cmd string) error {
		if strings.Contains(cmd, "rule add not fwmark") {
			return errors.New("no table")
		}
		return nil
	})
	if err := ApplyRoutes("pvpn0", 51820, []string{"0.0.0.0/0"}); err == nil {
		t.Fatal("expected error")
	}
}

func TestResolvedDNS_AppliesAndRestores(t *testing.T) {
	log := stubRun(t, nil)
	d := resolvedDNS{}
	if err := d.Apply([]netip.Addr{netip.MustParseAddr("10.2.0.1")}); err != nil {
		t.Fatal(err)
	}
	if err := d.Restore(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"resolvectl dns pvpn0 10.2.0.1",
		"resolvectl domain pvpn0 ~.",
		"resolvectl revert pvpn0",
	}
	if len(*log) != len(want) {
		t.Fatalf("got %q", *log)
	}
	for i, w := range want {
		if (*log)[i] != w {
			t.Fatalf("command %d = %q, want %q", i, (*log)[i], w)
		}
	}
}
