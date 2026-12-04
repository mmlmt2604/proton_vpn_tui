package protection

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeNFT struct {
	objects      []object
	transactions [][]byte
	fail         error
	beforeApply  func()
	nextHandle   int
}

func (f *fakeNFT) run(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(input) == 0 {
		if f.fail != nil && errors.Is(f.fail, ErrUnavailable) {
			return nil, f.fail
		}
		if strings.Join(args, " ") == "-j list tables" {
			tables := []object{{"table": object{"family": "ip", "name": "unrelated"}}}
			if len(f.objects) != 0 {
				tables = append(tables, object{"table": object{"family": "inet", "name": Table}})
			}
			return json.Marshal(nftDocument{NFTables: tables})
		}
		if strings.Join(args, " ") == "-j list table inet "+Table {
			return json.Marshal(nftDocument{NFTables: f.objects})
		}
		return nil, errors.New("unexpected nft inspection")
	}
	if strings.Join(args, " ") != "-j -f -" {
		return nil, errors.New("transaction must use stdin")
	}
	f.transactions = append(f.transactions, append([]byte(nil), input...))
	if f.beforeApply != nil {
		f.beforeApply()
	}
	if f.fail != nil {
		return nil, f.fail
	}
	var doc nftDocument
	if err := json.Unmarshal(input, &doc); err != nil {
		return nil, err
	}
	var next []object
	existing := len(f.objects) != 0
	for _, command := range doc.NFTables {
		if deletion, ok := command["delete"].(map[string]any); ok {
			target, _ := deletion["table"].(map[string]any)
			if !existing || target["family"] != "inet" || target["handle"] != f.objects[0]["table"].(map[string]any)["handle"] {
				return nil, errors.New("wrong table handle")
			}
			existing = false
			continue
		}
		addition, ok := command["create"].(map[string]any)
		if ok {
			if existing {
				return nil, errors.New("table exists")
			}
			table, ok := addition["table"].(map[string]any)
			if !ok || table["name"] != Table {
				return nil, errors.New("create escaped owned table")
			}
			f.nextHandle++
			table["handle"] = float64(f.nextHandle)
			existing = true
		} else {
			addition, ok = command["add"].(map[string]any)
			if !ok {
				return nil, errors.New("unexpected transaction command")
			}
		}
		next = append(next, addition)
	}

	f.objects = next
	return nil, nil
}

func testManager(t *testing.T) (*Manager, *fakeNFT) {
	t.Helper()
	dir := t.TempDir()
	fake := &fakeNFT{}
	m := New()
	m.ConfigPath, m.LockPath = filepath.Join(dir, "etc", "protection.json"), filepath.Join(dir, "run", "protection.lock")
	m.Runner, m.TunnelUp = fake.run, func() bool { return false }
	return m, fake
}

func requireState(t *testing.T, m *Manager, state State) Status {
	t.Helper()
	s, err := m.Status(context.Background())
	if err != nil || s.State != state {
		t.Fatalf("status=%+v err=%v, want %s", s, err, state)
	}
	return s
}

func TestLifecycleAndRestart(t *testing.T) {
	ctx := context.Background()
	m, f := testManager(t)
	requireState(t, m, Disabled)
	if err := m.Enable(ctx); err != nil {
		t.Fatal(err)
	}
	s := requireState(t, m, Blocked)
	if !s.Requested || !s.Enforced {
		t.Fatalf("enabled without enforcement: %+v", s)
	}
	if err := m.SetEndpoint(ctx, "198.51.100.9:51820", 51820); err != nil {
		t.Fatal(err)
	}
	m.TunnelUp = func() bool { return true }
	if s := requireState(t, m, Connected); s.Endpoint != "198.51.100.9:51820" {
		t.Fatal(s)
	}
	before := len(f.transactions)
	if err := m.Enable(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.transactions) != before {
		t.Fatal("repeated enable interrupted the endpoint")
	}
	// A new manager reads requested mode and the real rules, not process memory.
	restarted := New()
	restarted.ConfigPath, restarted.LockPath, restarted.Runner, restarted.TunnelUp = m.ConfigPath, m.LockPath, f.run, func() bool { return false }
	if s := requireState(t, restarted, Blocked); s.Endpoint == "" {
		t.Fatal("lost observed endpoint")
	}
	if err := restarted.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	if s := requireState(t, restarted, Blocked); s.Endpoint != "" {
		t.Fatal("boot restored stale endpoint exception")
	}
	if err := restarted.Block(ctx); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Disable(ctx); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Disable(ctx); err != nil {
		t.Fatal(err)
	}
	requireState(t, restarted, Disabled)
}

func TestEnableFailurePersistsIntentAndRetryRepairs(t *testing.T) {
	ctx := context.Background()
	m, f := testManager(t)
	f.fail = errors.New("simulated kernel rejection")
	f.beforeApply = func() {
		requested, err := m.Requested(ctx)
		if err != nil || !requested {
			t.Fatalf("firewall changed before durable enable intent: %v %v", requested, err)
		}
	}
	if err := m.Enable(ctx); !errors.Is(err, ErrEnforcement) {
		t.Fatal(err)
	}
	s, err := m.Status(ctx)
	if !errors.Is(err, ErrEnforcement) || s.State != EnforcementError || !s.Requested || s.Enforced {
		t.Fatalf("%+v %v", s, err)
	}
	f.fail = nil
	if err := m.Enable(ctx); err != nil {
		t.Fatal(err)
	}
	requireState(t, m, Blocked)
}

func TestDisableFailureRetainsBlocksAndRetryConverges(t *testing.T) {
	ctx := context.Background()
	m, f := testManager(t)
	if err := m.Enable(ctx); err != nil {
		t.Fatal(err)
	}
	f.fail = errors.New("delete rejected")
	f.beforeApply = func() {
		requested, err := m.Requested(ctx)
		if err != nil || requested {
			t.Fatalf("delete before durable disabled intent: %v %v", requested, err)
		}
	}
	if err := m.Disable(ctx); !errors.Is(err, ErrEnforcement) {
		t.Fatal(err)
	}
	s, err := m.Status(ctx)
	if !errors.Is(err, ErrEnforcement) || s.Requested || !s.Enforced || s.State != EnforcementError {
		t.Fatalf("%+v %v", s, err)
	}
	f.fail = nil
	if err := m.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	requireState(t, m, Disabled)
}

func TestPersistenceFailureDoesNotMutateFirewall(t *testing.T) {
	m, f := testManager(t)
	// A regular file cannot be the configuration's parent directory.
	if err := os.WriteFile(filepath.Dir(m.ConfigPath), []byte("occupied"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.Enable(context.Background()); err == nil {
		t.Fatal("expected persistence error")
	}
	if len(f.transactions) != 0 {
		t.Fatal("firewall changed despite failed persistence")
	}
}

func TestCorruptIntentFailsClosedAndExplicitDisableRecovers(t *testing.T) {
	for _, input := range []string{`{`, `{"version":1}`, `{"version":2,"enabled":true}`, `{"version":1,"enabled":false} {}`, `{"version":1,"enabled":false,"other":1}`} {
		t.Run(input, func(t *testing.T) {
			m, f := testManager(t)
			if err := os.MkdirAll(filepath.Dir(m.ConfigPath), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(m.ConfigPath, []byte(input), 0600); err != nil {
				t.Fatal(err)
			}
			if err := m.Restore(context.Background()); !errors.Is(err, ErrConfiguration) {
				t.Fatal(err)
			}
			if len(f.objects) == 0 {
				t.Fatal("corrupt config was treated as disabled")
			}
			s, err := m.Status(context.Background())
			if !errors.Is(err, ErrConfiguration) || s.ConfigValid || s.State != EnforcementError || !s.Enforced {
				t.Fatalf("%+v %v", s, err)
			}
			if err := m.Disable(context.Background()); err != nil {
				t.Fatal(err)
			}
			requireState(t, m, Disabled)
		})
	}
}

func TestEndpointFamiliesInjectionAndAtomicFailure(t *testing.T) {
	ctx := context.Background()
	m, f := testManager(t)
	if err := m.Enable(ctx); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"198.51.100.8:443", "[2001:db8::1]:51820", "[::ffff:198.51.100.9]:53"} {
		if err := m.SetEndpoint(ctx, endpoint, 51820); err != nil {
			t.Fatal(err)
		}
		s := requireState(t, m, Blocked)
		if s.Endpoint == "" {
			t.Fatal("missing endpoint")
		}
	}
	before := len(f.transactions)
	for _, endpoint := range []string{"vpn.example:443", "198.51.100.8:0", "127.0.0.1:53", "[::]:443", "[fe80::1%eth0]:443", "198.51.100.8:443; flush ruleset", "198.51.100.8:443\nflush ruleset", "[ff02::1]:443", "198.51.100.8:65536"} {
		if err := m.SetEndpoint(ctx, endpoint, 51820); err == nil {
			t.Fatalf("accepted %q", endpoint)
		}
	}
	if len(f.transactions) != before {
		t.Fatal("invalid endpoint reached nft")
	}
	previous := requireState(t, m, Blocked).Endpoint
	f.fail = errors.New("atomic batch rejected")
	if err := m.SetEndpoint(ctx, "[2001:db8::2]:443", 51820); !errors.Is(err, ErrEnforcement) {
		t.Fatal(err)
	}
	if got := requireState(t, m, Blocked).Endpoint; got != previous {
		t.Fatalf("failed replacement changed old policy %s -> %s", previous, got)
	}
	f.fail = nil
	if err := m.Block(ctx); err != nil {
		t.Fatal(err)
	}
	if got := requireState(t, m, Blocked).Endpoint; got != "" {
		t.Fatal(got)
	}
	for _, transaction := range f.transactions {
		text := string(transaction)
		if strings.Contains(text, "flush") || strings.Contains(text, "established") || strings.Contains(text, "unrelated") {
			t.Fatalf("unsafe transaction: %s", text)
		}
	}
}

func TestMissingToolAndCommandDeadline(t *testing.T) {
	m, f := testManager(t)
	f.fail = ErrUnavailable
	if err := m.Enable(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	s, err := m.Status(context.Background())
	if !errors.Is(err, ErrUnavailable) || !s.Requested || s.State != EnforcementError {
		t.Fatalf("%+v %v", s, err)
	}
	m.Timeout = 10 * time.Millisecond
	m.Runner = func(ctx context.Context, _ []byte, _ ...string) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }
	if err := m.Enable(context.Background()); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrEnforcement) {
		t.Fatal(err)
	}
}

func TestStatusRejectsWeakenedOrExtraRules(t *testing.T) {
	for _, tamper := range []string{"policy", "extra-rule", "missing-forward", "endpoint", "extra-table-field"} {
		t.Run(tamper, func(t *testing.T) {
			m, f := testManager(t)
			if err := m.Enable(context.Background()); err != nil {
				t.Fatal(err)
			}
			switch tamper {
			case "policy":
				f.objects[1]["chain"].(map[string]any)["policy"] = "accept"
			case "extra-rule":
				f.objects = append(f.objects, object{"rule": object{"family": "inet", "table": Table, "chain": "output", "expr": []object{{"accept": nil}}}})
			case "missing-forward":
				f.objects = f.objects[:len(f.objects)-1]
			case "endpoint":
				f.objects[3]["rule"].(map[string]any)["expr"] = []object{{"accept": nil}}
			case "extra-table-field":
				f.objects[0]["table"].(map[string]any)["flags"] = []string{"dormant"}
			}
			s, err := m.Status(context.Background())
			if !errors.Is(err, ErrEnforcement) || s.Enforced || s.State != EnforcementError {
				t.Fatalf("accepted tampered table: %+v %v", s, err)
			}
			if err := m.Enable(context.Background()); err != nil {
				t.Fatal(err)
			}
			requireState(t, m, Blocked)
		})
	}
}

func TestHostnameRequiresPreResolution(t *testing.T) {
	m, _ := testManager(t)
	ctx := context.Background()
	if err := m.Enable(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.SetEndpoint(ctx, "vpn.invalid:51820", 51820); !errors.Is(err, ErrPreResolutionRequired) {
		t.Fatal(err)
	}
}

func TestDisabledIntegrationDoesNotRequireNFTOrLiteralEndpoint(t *testing.T) {
	m, f := testManager(t)
	f.fail = ErrUnavailable
	ctx := context.Background()
	if err := m.SetEndpoint(ctx, "vpn.example:51820", 51820); err != nil {
		t.Fatal("disabled hostname profile rejected:", err)
	}
	if err := m.Block(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.Restore(ctx); err != nil {
		t.Fatal("disabled helper startup required nft:", err)
	}
	s := requireState(t, m, Disabled)
	if s.InspectionAvailable || s.Requested || s.Enforced {
		t.Fatalf("missing nft reported enforcement: %+v", s)
	}
	if len(f.transactions) != 0 {
		t.Fatal("disabled integration mutated firewall")
	}
	if err := m.Enable(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if err := m.SetEndpoint(ctx, "vpn.example:51820", 51820); !errors.Is(err, ErrPreResolutionRequired) {
		t.Fatal("enabled hostname accepted:", err)
	}
}

func TestConcurrentManagersAndCanceledLock(t *testing.T) {
	m, f := testManager(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	err := m.locked(context.Background(), func() error { return m.Enable(ctx) })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lock did not respect cancellation: %v", err)
	}
	if len(f.transactions) != 0 {
		t.Fatal("lock contender changed firewall")
	}
	if err := m.Enable(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// Intent is saved before cleanup, so a broken nft cannot keep protection
// requested after the user turned it off.
func TestDisablePersistsIntentWhenInspectionFails(t *testing.T) {
	m, f := testManager(t)
	ctx := context.Background()
	if err := m.Enable(ctx); err != nil {
		t.Fatal(err)
	}
	f.fail = ErrUnavailable
	if err := m.Disable(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	if requested, err := m.Requested(ctx); err != nil || requested {
		t.Fatalf("requested = %v, err = %v", requested, err)
	}
}
