package profile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"proton_vpn_tui/internal/vpn"
)

func TestStoreSaveUsesSecurePermissionsAndDeterministicNames(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "profiles")
	store := NewStore(dir)
	wantConfig := vpn.WireGuardConfig{
		PrivateKey:    "private-key-material",
		PeerPublicKey: "public-key-material",
		Endpoint:      "vpn.example:51820",
	}

	for i, wantName := range []string{"nl", "nl-2", "nl-3"} {
		got, err := store.Save(Profile{
			Name:       "nested/nl.conf",
			ImportedAt: time.Date(2026, time.July, 15, i, 0, 0, 0, time.UTC),
			Config:     wantConfig,
		})
		if err != nil {
			t.Fatalf("Save() call %d error = %v", i+1, err)
		}
		if got.Name != wantName {
			t.Fatalf("Save() call %d Name = %q, want %q", i+1, got.Name, wantName)
		}

		info, err := os.Stat(filepath.Join(dir, wantName+".json"))
		if err != nil {
			t.Fatalf("stat saved profile: %v", err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("saved profile mode = %04o, want 0600", got)
		}
	}

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat profile directory: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Fatalf("profile directory mode = %04o, want 0700", got)
	}
	assertNoStoreTemps(t, dir)

	raw, err := os.ReadFile(filepath.Join(dir, "nl.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(raw)), "source") || strings.Contains(string(raw), "nested/nl.conf") {
		t.Fatalf("saved profile contains a source path field: %s", raw)
	}
}

func TestStoreSaveRemovesTemporaryFileAfterInstallFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "profiles")
	store := NewStore(dir)
	wantErr := errors.New("link failed")
	store.install = func(string, string) error { return wantErr }

	_, err := store.Save(Profile{Name: "nl"})
	if !errors.Is(err, wantErr) {
		t.Fatalf("Save() error = %v, want error wrapping %v", err, wantErr)
	}
	assertNoStoreTemps(t, dir)

	entries, readErr := os.ReadDir(dir)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("profile directory contains files after failed save: %v", entries)
	}
}

func TestStoreSaveRetriesWhenDestinationAppearsDuringInstall(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "profiles")
	store := NewStore(dir)
	original := []byte("existing profile")
	realInstall := store.install
	installCalls := 0
	store.install = func(temporary, destination string) error {
		installCalls++
		if installCalls == 1 {
			if err := os.WriteFile(destination, original, 0o600); err != nil {
				t.Fatalf("create racing destination: %v", err)
			}
		}
		return realInstall(temporary, destination)
	}

	got, err := store.Save(Profile{Name: "nl"})
	if err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	preserved, err := os.ReadFile(filepath.Join(dir, "nl.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(preserved, original) {
		t.Fatalf("racing destination was overwritten: got %q, want %q", preserved, original)
	}
	if got.Name != "nl-2" {
		t.Fatalf("Save() Name = %q, want %q", got.Name, "nl-2")
	}
	if installCalls != 2 {
		t.Fatalf("install calls = %d, want 2", installCalls)
	}
	info, err := os.Stat(filepath.Join(dir, got.Name+".json"))
	if err != nil {
		t.Fatalf("stat installed profile: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("installed profile mode = %04o, want 0600", mode)
	}
	installedJSON, err := os.ReadFile(filepath.Join(dir, got.Name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var installed Profile
	if err := json.Unmarshal(installedJSON, &installed); err != nil {
		t.Fatalf("decode installed profile: %v", err)
	}
	if installed.Name != got.Name {
		t.Fatalf("installed profile Name = %q, want returned Name %q", installed.Name, got.Name)
	}
	assertNoStoreTemps(t, dir)
}

func TestStoreListReturnsSortedDecodedProfiles(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)
	profiles := []Profile{
		{Name: "zulu", ImportedAt: time.Date(2026, 7, 15, 2, 0, 0, 0, time.UTC), Config: vpn.WireGuardConfig{Endpoint: "z.example:51820"}},
		{Name: "alpha", ImportedAt: time.Date(2026, 7, 15, 1, 0, 0, 0, time.UTC), Config: vpn.WireGuardConfig{Endpoint: "a.example:51820"}},
	}
	for _, profile := range profiles {
		if _, err := store.Save(profile); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("not JSON"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "ignored.json"), 0o700); err != nil {
		t.Fatal(err)
	}

	got, err := store.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	want := []Profile{profiles[1], profiles[0]}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("List() = %#v, want %#v", got, want)
	}
}

func TestStoreListMalformedJSONNamesFileWithoutLeakingContents(t *testing.T) {
	dir := t.TempDir()
	filename := "broken.json"
	secret := "private-key-secret"
	malformed := `{"name":"nl","config":{"PrivateKey":"` + secret + `"}`
	if err := os.WriteFile(filepath.Join(dir, filename), []byte(malformed), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := NewStore(dir).List()
	if err == nil {
		t.Fatal("List() error = nil")
	}
	if !strings.Contains(err.Error(), filename) {
		t.Fatalf("List() error = %q, want filename %q", err, filename)
	}
	for _, forbidden := range []string{secret, malformed, "PrivateKey"} {
		if strings.Contains(err.Error(), forbidden) {
			t.Fatalf("List() error leaked profile contents: %v", err)
		}
	}
}

func TestStoreListMissingDirectoryIsEmpty(t *testing.T) {
	got, err := NewStore(filepath.Join(t.TempDir(), "missing")).List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("List() = %#v, want empty", got)
	}
}

func assertNoStoreTemps(t *testing.T, dir string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, ".tmp-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("temporary files remain: %v", matches)
	}
}
