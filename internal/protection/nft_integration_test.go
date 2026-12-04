package protection

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// This test changes only an explicitly authorized disposable container's
// network namespace. scripts/protection-smoke.sh supplies that environment.
func TestNFTIsolatedContainer(t *testing.T) {
	if os.Getenv("PVPN_PROTECTION_ISOLATED_CONTAINER") != "1" {
		t.Skip("requires scripts/protection-smoke.sh isolated container")
	}
	if runtime.GOOS != "linux" {
		t.Fatal("isolated smoke requires Linux")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("refusing firewall test outside Docker")
	}
	ctx := context.Background()
	m, _ := testManager(t)
	m.Runner = runNFT
	if present, err := m.tablePresent(ctx); err != nil || present {
		t.Fatalf("smoke namespace not clean: present=%v err=%v", present, err)
	}
	fixture := nftDocument{NFTables: []object{{"add": object{"table": object{"family": "inet", "name": "pvpn_smoke_unrelated"}}}}}
	if err := m.transaction(ctx, fixture); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Disable(ctx); err != nil {
			t.Error(err)
		}
		if err := m.transaction(ctx, nftDocument{NFTables: []object{{"delete": object{"table": object{"family": "inet", "name": "pvpn_smoke_unrelated"}}}}}); err != nil {
			t.Error(err)
		}
	})
	if err := m.Enable(ctx); err != nil {
		t.Fatal(err)
	}
	requireState(t, m, Blocked)
	for _, endpoint := range []string{"198.51.100.9:51820", "[2001:db8::9]:443"} {
		if err := m.SetEndpoint(ctx, endpoint, 51820); err != nil {
			out, inspectErr := m.run(ctx, nil, "-j", "list", "table", "inet", Table)
			t.Fatalf("endpoint %s: %v; actual table %s; inspection error %v", endpoint, err, out, inspectErr)
		}
		if got := requireState(t, m, Blocked).Endpoint; got != endpoint {
			t.Fatalf("endpoint=%s want=%s", got, endpoint)
		}
		if err := m.Enable(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Block(ctx); err != nil {
		t.Fatal(err)
	}
	if got := requireState(t, m, Blocked).Endpoint; got != "" {
		t.Fatal("block retained endpoint")
	}
	if err := m.SetEndpoint(ctx, "198.51.100.8:443", 51820); err != nil {
		t.Fatal(err)
	}
	if err := m.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	if got := requireState(t, m, Blocked).Endpoint; got != "" {
		t.Fatal("restore retained endpoint")
	}
	if err := m.Disable(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.Disable(ctx); err != nil {
		t.Fatal(err)
	}
	requireState(t, m, Disabled)
	if _, err := m.run(ctx, nil, "-j", "list", "table", "inet", "pvpn_smoke_unrelated"); err != nil {
		t.Fatal("cleanup removed unrelated table:", err)
	}
}

// Two managers share one network namespace but keep separate configuration
// directories, as two WSL distributions would. The one that did not install the
// table must not delete or replace it.
func TestForeignOwnerIsolatedContainer(t *testing.T) {
	if os.Getenv("PVPN_PROTECTION_ISOLATED_CONTAINER") != "1" {
		t.Skip("requires scripts/protection-smoke.sh isolated container")
	}
	if runtime.GOOS != "linux" {
		t.Fatal("isolated smoke requires Linux")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("refusing firewall test outside Docker")
	}
	ctx := context.Background()
	owner, _ := testManager(t)
	owner.Runner = runNFT
	if present, err := owner.tablePresent(ctx); err != nil || present {
		t.Fatalf("smoke namespace not clean: present=%v err=%v", present, err)
	}
	if err := owner.Enable(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Disable(ctx) })

	foreign := New()
	dir := t.TempDir()
	foreign.ConfigPath, foreign.LockPath = filepath.Join(dir, "etc", "protection.json"), filepath.Join(dir, "run", "protection.lock")
	foreign.Runner = runNFT
	foreign.TunnelUp = func() bool { return false }

	for _, op := range []struct {
		name string
		fn   func() error
	}{
		{"restore", func() error { return foreign.Restore(ctx) }},
		{"disable", func() error { return foreign.Disable(ctx) }},
		{"enable", func() error { return foreign.Enable(ctx) }},
	} {
		if err := op.fn(); !errors.Is(err, ErrOwnership) {
			t.Fatalf("%s: err=%v, want ErrOwnership", op.name, err)
		}
		if present, err := owner.tablePresent(ctx); err != nil || !present {
			t.Fatalf("%s removed the owner's table: present=%v err=%v", op.name, present, err)
		}
	}
	// An unmarked table in the namespace is equally foreign.
	if err := owner.Disable(ctx); err != nil {
		t.Fatal(err)
	}
	if err := owner.transaction(ctx, nftDocument{NFTables: []object{{"add": object{"table": object{"family": "inet", "name": Table}}}}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = owner.transaction(ctx, nftDocument{NFTables: []object{{"delete": object{"table": object{"family": "inet", "name": Table}}}}})
	})
	if err := owner.Restore(ctx); !errors.Is(err, ErrOwnership) {
		t.Fatalf("unmarked table was treated as owned: %v", err)
	}
}
