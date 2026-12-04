package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"proton_vpn_tui/internal/api"
)

func TestFileStore_RoundTrip(t *testing.T) {
	s := NewFileStore(t.TempDir())
	want := api.Session{UID: "uid", AccessToken: "access", RefreshToken: "refresh", SavedAt: time.Unix(1, 0).UTC()}
	if err := s.SaveSession(want); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveSeed([]byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadSession()
	if err != nil {
		t.Fatal(err)
	}
	if got.UID != want.UID || got.AccessToken != want.AccessToken {
		t.Fatalf("session = %#v", got)
	}
	seed, err := s.LoadSeed()
	if err != nil {
		t.Fatal(err)
	}
	if string(seed) != string([]byte{1, 2, 3}) {
		t.Fatalf("seed = %v", seed)
	}
}

func TestFileStore_Perms0600(t *testing.T) {
	dir := t.TempDir()
	s := NewFileStore(dir)
	if err := s.SaveSession(api.Session{UID: "uid"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "session.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("mode = %v, want 0600", got)
	}
}

func TestOpen_ExplicitFilePolicy(t *testing.T) {
	t.Setenv("PVPN_SECRET_STORE", "file")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	s := Open()
	if s == nil {
		t.Fatal("Open returned nil")
	}
	if _, err := s.LoadSession(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("LoadSession err = %v, want ErrNotFound", err)
	}
}
