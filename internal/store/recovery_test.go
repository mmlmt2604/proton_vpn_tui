package store

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestMigrationConflictPreservesBothIdentities(t *testing.T) {
	dir, files := legacyPair(t)
	kr := newKeyring()
	kr.values[seedAccount] = encode([]byte{9, 9, 9})
	st := OpenWithOptions(Options{Dir: dir, Keyring: kr})
	if err := Migrate(st); !errors.Is(err, ErrConflict) {
		t.Fatalf("migrate = %v", err)
	}
	if _, err := st.LoadSeed(); !errors.Is(err, ErrConflict) {
		t.Fatal("load silently changed the legacy identity")
	}
	if _, err := files.LoadSession(); err != nil {
		t.Fatal("session source lost")
	}
	if _, err := files.LoadSeed(); err != nil {
		t.Fatal("seed source lost")
	}
	if got := kr.values[seedAccount]; got != encode([]byte{9, 9, 9}) {
		t.Fatal("destination identity overwritten")
	}
}

func TestConcurrentSeedCreationPreservesOneIdentity(t *testing.T) {
	dir := t.TempDir()
	kr := newKeyring()
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, seed := range [][]byte{{1, 2, 3}, {4, 5, 6}} {
		wg.Add(1)
		go func(seed []byte) {
			defer wg.Done()
			st := OpenWithOptions(Options{Dir: dir, Keyring: kr})
			errs <- st.SaveSeed(seed)
		}(seed)
	}
	wg.Wait()
	close(errs)
	var saved, conflicts int
	for err := range errs {
		if err == nil {
			saved++
		} else if errors.Is(err, ErrConflict) {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	if saved != 1 || conflicts != 1 {
		t.Fatalf("saved %d seeds with %d conflicts", saved, conflicts)
	}
}

func TestMigrationHonorsCredentialWriterLock(t *testing.T) {
	dir, files := legacyPair(t)
	kr := newKeyring()
	st := OpenWithOptions(Options{Dir: dir, Keyring: kr})
	unlock, err := lockCredentials(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(unlock)
	if err := Migrate(st); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("migration ignored writer lock: %v", err)
	}
	if len(kr.values) != 0 {
		t.Fatal("migration wrote while another writer held the lock")
	}
	if _, err := files.LoadSession(); err != nil {
		t.Fatal("source session lost")
	}
	if _, err := files.LoadSeed(); err != nil {
		t.Fatal("source seed lost")
	}
	unlock()
	if err := Migrate(st); err != nil {
		t.Fatal("retry after lock release failed", err)
	}
}

func TestProcessKeyringStalledBusReturnsWithinBudget(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux Secret Service integration")
	}
	dir := t.TempDir()
	socket := filepath.Join(dir, "bus")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	disconnected := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			close(disconnected)
			return
		}
		defer conn.Close()
		// Never answer the D-Bus authentication handshake.
		_, _ = io.Copy(io.Discard, conn)
		close(disconnected)
	}()
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+socket)
	st := OpenWithOptions(Options{Dir: filepath.Join(dir, "credentials")})
	started := time.Now()
	if err := Check(st); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("check = %v", err)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("stalled service exceeded deadline: %s", elapsed)
	}
	select {
	case <-disconnected:
	case <-time.After(time.Second):
		t.Fatal("timed out worker left a D-Bus connection running")
	}
	if _, err := os.Stat(filepath.Join(dir, "credentials", "seed.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stalled service wrote plaintext")
	}
}
