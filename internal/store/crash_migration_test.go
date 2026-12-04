package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"proton_vpn_tui/internal/api"
)

func TestMigrationReportsAndPreservesPlaintextCrashFiles(t *testing.T) {
	for _, name := range []string{"session.json.tmp", "seed.json.tmp", ".session.json-crash", ".seed.json-crash"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			files := NewFileStore(dir)
			if err := files.SaveSession(api.Session{AccessToken: "committed-fixture"}); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, []byte("recoverable-uncommitted-fixture"), 0600); err != nil {
				t.Fatal(err)
			}
			st := OpenWithOptions(Options{Policy: "keyring", Dir: dir, Keyring: newKeyring()})
			if !BackendInfo(st).LegacyFiles {
				t.Fatal("plaintext crash file hidden")
			}
			if err := Migrate(st); !errors.Is(err, ErrPlaintextRemains) {
				t.Fatalf("migration error=%v", err)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != "recoverable-uncommitted-fixture" {
				t.Fatal("crash state lost")
			}
			if _, err := files.LoadSession(); err != nil {
				t.Fatal("committed source removed after rejected migration")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := Migrate(st); err != nil {
				t.Fatal(err)
			}
			if BackendInfo(st).LegacyFiles {
				t.Fatal("legacy flag retained after successful migration")
			}
		})
	}
}

func TestCrashFileWithoutCommittedCredentialsStillBlocksMigration(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "seed.json.tmp"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	st := OpenWithOptions(Options{Policy: "keyring", Dir: dir, Keyring: newKeyring()})
	if !BackendInfo(st).LegacyFiles {
		t.Fatal("orphan crash file hidden")
	}
	if err := Migrate(st); !errors.Is(err, ErrPlaintextRemains) {
		t.Fatalf("error=%v", err)
	}
}
