package main

import (
	"errors"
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
