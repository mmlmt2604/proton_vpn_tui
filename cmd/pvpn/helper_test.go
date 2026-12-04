package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAcquireHelperLockSerializesEngineOwners(t *testing.T) {
	path := filepath.Join(t.TempDir(), "engine.lock")
	first, err := acquireHelperLock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()

	if _, err := acquireHelperLock(path); !errors.Is(err, errHelperAlreadyRunning) {
		t.Fatalf("second lock error = %v, want %v", err, errHelperAlreadyRunning)
	}

	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	replacement, err := acquireHelperLock(path)
	if err != nil {
		t.Fatalf("replacement lock: %v", err)
	}
	if err := replacement.Close(); err != nil {
		t.Fatal(err)
	}
}

// A root CLI command can create the runtime directory 0700 before the helper
// starts, which would hide the socket from the authorized user.
func TestPrepareHelperRuntimeDirRepairsRestrictiveMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pvpn")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := prepareHelperRuntimeDir(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o755 {
		t.Fatalf("mode = %o, want 755", got)
	}
}
