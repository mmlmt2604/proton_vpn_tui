package netcfg

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

var _ func(string, int, []string) []string = BuildRoutePlan
var _ func(string, int, []string) error = ApplyRoutes

func TestRouteFamilies(t *testing.T) {
	tests := []struct {
		name    string
		allowed []string
		v4, v6  bool
	}{
		{"v4", []string{"0.0.0.0/0"}, true, false},
		{"v6", []string{"::/0"}, false, true},
		{"dual", []string{"0.0.0.0/0", "::/0"}, true, true},
		{"split only", []string{"10.0.0.0/8", "2001:db8::/32"}, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v4, v6 := RouteFamilies(tt.allowed)
			if v4 != tt.v4 || v6 != tt.v6 {
				t.Fatalf("got %v/%v", v4, v6)
			}
		})
	}
}

func TestRoutePlan(t *testing.T) {
	got := BuildRoutePlan("pvpn0", 51820, []string{"0.0.0.0/0", "::/0"})
	want := []string{
		"-4 route add unreachable default table 51820 metric 42760",
		"-4 rule add not fwmark 51820 table 51820 pref 5210",
		"-4 rule add table main suppress_prefixlength 0 pref 5200",
		"-4 route add default dev pvpn0 table 51820",
		"-6 route add unreachable default table 51820 metric 42760",
		"-6 rule add not fwmark 51820 table 51820 pref 5210",
		"-6 rule add table main suppress_prefixlength 0 pref 5200",
		"-6 route add default dev pvpn0 table 51820",
	}
	if len(got) != len(want) {
		t.Fatalf("len = %d", len(got))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d]=%q want %q", i, got[i], want[i])
		}
	}
}

func TestRoutePlan_IPv4OnlyBlocksIPv6Default(t *testing.T) {
	got := BuildRoutePlan("pvpn0", 51820, []string{"0.0.0.0/0"})
	want := []string{
		"-4 route add unreachable default table 51820 metric 42760",
		"-4 rule add not fwmark 51820 table 51820 pref 5210",
		"-4 rule add table main suppress_prefixlength 0 pref 5200",
		"-4 route add default dev pvpn0 table 51820",
		"-6 rule add unreachable pref 5210",
		"-6 rule add table main suppress_prefixlength 0 pref 5200",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("route plan = %q, want %q", got, want)
	}
}

func TestRestoreRoutes_MissingStateIsIdempotentAndAttemptsEveryCleanup(t *testing.T) {
	var calls []string
	original := Run
	Run = func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return []byte("RTNETLINK answers: No such file or directory"), errors.New("exit status 2")
	}
	t.Cleanup(func() { Run = original })

	if err := RestoreRoutes("pvpn0", 51820, true, true, true); err != nil {
		t.Fatalf("RestoreRoutes missing-state error = %v, want nil", err)
	}
	if len(calls) != 8 {
		t.Fatalf("cleanup calls = %d, want 8: %q", len(calls), calls)
	}
}

func TestRestoreRoutes_JoinsRealErrorsAndStillAttemptsEveryCleanup(t *testing.T) {
	firstErr := errors.New("first route cleanup failed")
	lastErr := errors.New("last route cleanup failed")
	var calls []string
	original := Run
	Run = func(name string, args ...string) ([]byte, error) {
		command := name + " " + strings.Join(args, " ")
		calls = append(calls, command)
		switch len(calls) {
		case 1:
			return []byte("permission denied"), firstErr
		case 8:
			return []byte("operation not permitted"), lastErr
		default:
			return []byte("RTNETLINK answers: No such file or directory"), errors.New("exit status 2")
		}
	}
	t.Cleanup(func() { Run = original })

	err := RestoreRoutes("pvpn0", 51820, true, true, true)
	if !errors.Is(err, firstErr) || !errors.Is(err, lastErr) {
		t.Fatalf("RestoreRoutes error = %v, want both real cleanup errors", err)
	}
	if len(calls) != 8 {
		t.Fatalf("cleanup calls = %d, want 8: %q", len(calls), calls)
	}
	for _, want := range []string{"ip -4 route del default dev pvpn0 table 51820", "ip -6 route del unreachable default table 51820 metric 42760"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q missing command context %q", err, want)
		}
	}
}

func TestRestoreRoutes_IPv4OnlyUsesExactOwnedSelectorsAndRemovesIPv6Block(t *testing.T) {
	var calls []string
	original := Run
	Run = func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	}
	t.Cleanup(func() { Run = original })

	if err := RestoreRoutes("pvpn0", 51820, true, false, true); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ip -4 route del default dev pvpn0 table 51820",
		"ip -4 rule del table main suppress_prefixlength 0 pref 5200",
		"ip -4 rule del not fwmark 51820 table 51820 pref 5210",
		"ip -4 route del unreachable default table 51820 metric 42760",
		"ip -6 rule del table main suppress_prefixlength 0 pref 5200",
		"ip -6 rule del unreachable pref 5210",
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("cleanup calls = %q, want %q", calls, want)
	}
}

func TestRestoreRoutes_LegacyJournalNeverFlushesSharedTable(t *testing.T) {
	var calls []string
	original := Run
	Run = func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	}
	t.Cleanup(func() { Run = original })

	if err := RestoreRoutes("pvpn0", 51820, true, false, false); err != nil {
		t.Fatal(err)
	}
	for _, call := range calls {
		if strings.Contains(call, " flush ") {
			t.Fatalf("destructive table flush remains in cleanup: %q", call)
		}
	}
}

func TestSelectRoutingTableSkipsRoutesAndPolicyRuleReferences(t *testing.T) {
	original := Run
	Run = func(_ string, args ...string) ([]byte, error) {
		command := strings.Join(args, " ")
		if strings.Contains(command, "route show table 51820") {
			return []byte("default dev another-vpn\n"), nil
		}
		if strings.Contains(command, "rule show") {
			return []byte("1000: from all lookup 51821\n"), nil
		}
		return nil, nil
	}
	t.Cleanup(func() { Run = original })

	got, err := SelectRoutingTable(51820)
	if err != nil {
		t.Fatal(err)
	}
	if got != 51822 {
		t.Fatalf("selected table = %d, want 51822", got)
	}
}

func TestRuleReferencesTableMatchesWholeTableID(t *testing.T) {
	rules := "1000: from all lookup 518201\n1001: from all table 42\n"
	if ruleReferencesTable(rules, "51820") {
		t.Fatal("partial table number matched")
	}
	if !ruleReferencesTable(rules, "42") {
		t.Fatal("table reference not detected")
	}
}

func TestSelectRoutingTableRejectsOwnedPolicyPriority(t *testing.T) {
	original := Run
	Run = func(_ string, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "-4 rule show") {
			return []byte("5200: from all lookup main\n"), nil
		}
		return nil, nil
	}
	t.Cleanup(func() { Run = original })

	if _, err := SelectRoutingTable(51820); err == nil || !strings.Contains(err.Error(), "priority") {
		t.Fatalf("SelectRoutingTable error = %v, want priority collision", err)
	}
}

func TestRulePriorityOccupiedMatchesWholePriority(t *testing.T) {
	rules := "52000: from all lookup main\n5210: from all unreachable\n"
	if rulePriorityOccupied(rules, 5200) {
		t.Fatal("partial priority matched")
	}
	if !rulePriorityOccupied(rules, 5210) {
		t.Fatal("exact priority was not detected")
	}
}
