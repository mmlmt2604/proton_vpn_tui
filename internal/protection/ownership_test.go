package protection

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// seedObjects builds a table listing exactly as rules would for owner, plus a
// kernel table handle so a foreign owner can be inspected and, when owned,
// deleted.
func seedObjects(owner string, endpoint string, mark uint32) []object {
	objects := []object{object{"table": object{"family": "inet", "name": Table, "handle": float64(1)}}}
	for _, name := range []string{"output", "forward"} {
		objects = append(objects, object{"chain": chainObject(name)})
	}
	for _, rule := range rules(endpoint, mark, owner) {
		objects = append(objects, object{"rule": rule})
	}
	return objects
}

// foreignManager shares the same fake nft namespace as m but has a separate
// configuration directory, like a second WSL distribution.
func foreignManager(t *testing.T, fake *fakeNFT) *Manager {
	t.Helper()
	dir := t.TempDir()
	m := New()
	m.ConfigPath, m.LockPath = filepath.Join(dir, "etc", "protection.json"), filepath.Join(dir, "run", "protection.lock")
	m.Runner, m.TunnelUp = fake.run, func() bool { return false }
	return m
}

func assertNoOwnerFile(t *testing.T, m *Manager) {
	t.Helper()
	if _, err := os.Lstat(m.ConfigPath + ".owner"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("foreign operation wrote an identity file: %v", err)
	}
}

func assertAbsentConfig(t *testing.T, m *Manager) {
	t.Helper()
	if _, err := os.Lstat(m.ConfigPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("foreign operation wrote configuration: %v", err)
	}
}

func TestForeignTableSurvivesRestoreDisableAndEnable(t *testing.T) {
	ctx := context.Background()
	owner, fake := testManager(t)
	if err := owner.Enable(ctx); err != nil {
		t.Fatal(err)
	}
	token, err := owner.readOwner()
	if err != nil || token == "" {
		t.Fatalf("owner token missing: %q %v", token, err)
	}
	// The shared namespace now holds owner's table. foreign simulates a second
	// distribution with an absent config and identity file.
	foreign := foreignManager(t, fake)
	before := append([]object(nil), fake.objects...)
	transactions := len(fake.transactions)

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
		if !sameJSON(fake.objects, before) {
			t.Fatalf("%s mutated the foreign table", op.name)
		}
		if len(fake.transactions) != transactions {
			t.Fatalf("%s issued a firewall transaction", op.name)
		}
		assertAbsentConfig(t, foreign)
		assertNoOwnerFile(t, foreign)
	}
	// The owning distribution still controls its own table.
	if err := owner.Disable(ctx); err != nil {
		t.Fatal(err)
	}
	if present, err := owner.tablePresent(ctx); err != nil || present {
		t.Fatalf("owner could not remove its table: present=%v err=%v", present, err)
	}
}

func TestOwnTableWithAbsentConfigIsRecovered(t *testing.T) {
	ctx := context.Background()
	m, f := testManager(t)
	if err := m.Enable(ctx); err != nil {
		t.Fatal(err)
	}
	// Configuration was lost, but the identity file and the table remain.
	if err := os.Remove(m.ConfigPath); err != nil {
		t.Fatal(err)
	}
	if err := m.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	if present, err := m.tablePresent(ctx); err != nil || present {
		t.Fatalf("restore did not remove owned table: present=%v err=%v", present, err)
	}
	_ = f
}

func TestEnablePersistsBeforeEnforcementAndOwnershipPrecheck(t *testing.T) {
	ctx := context.Background()
	m, f := testManager(t)
	// A foreign table is already present in the shared namespace.
	f.objects = seedObjects("deadbeefdeadbeefdeadbeefdeadbeef", "", 0)
	if err := m.Enable(ctx); !errors.Is(err, ErrOwnership) {
		t.Fatal(err)
	}
	if requested, err := m.Requested(ctx); err != nil || requested {
		t.Fatalf("enable wrote intent despite foreign table: %v %v", requested, err)
	}
	assertNoOwnerFile(t, m)
	if len(f.transactions) != 0 {
		t.Fatal("enable mutated the firewall")
	}
}
