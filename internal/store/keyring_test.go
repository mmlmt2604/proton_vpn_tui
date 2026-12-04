package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"proton_vpn_tui/internal/api"
)

type fakeKeyring struct {
	mu         sync.Mutex
	values     map[string]string
	failure    error
	failSet    string
	failDelete string
	failRead   string
	block      bool
	deleted    []string
}

func newKeyring() *fakeKeyring { return &fakeKeyring{values: make(map[string]string)} }
func (f *fakeKeyring) Get(ctx context.Context, service, account string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.block {
		<-ctx.Done()
		return "", ctx.Err()
	}
	if f.failure != nil {
		return "", f.failure
	}
	v, ok := f.values[account]
	if !ok {
		return "", ErrNotFound
	}
	if f.failRead == account {
		return "", errors.New("readback failed with secret-access-token")
	}
	return v, nil
}
func (f *fakeKeyring) Set(ctx context.Context, service, account, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failure != nil {
		return f.failure
	}
	if account == f.failSet {
		return errors.New("backend failed with secret-access-token")
	}
	f.values[account] = value
	return nil
}
func (f *fakeKeyring) Delete(ctx context.Context, service, account string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleted = append(f.deleted, account)
	if f.block {
		<-ctx.Done()
		return ctx.Err()
	}
	if f.failure != nil {
		return f.failure
	}
	if account == f.failDelete {
		return errors.New("delete failed with secret-access-token")
	}
	if _, ok := f.values[account]; !ok {
		return ErrNotFound
	}
	delete(f.values, account)
	return nil
}

func TestKeyringRoundTripWithoutPlaintext(t *testing.T) {
	for _, policy := range []string{"auto", "keyring"} {
		t.Run(policy, func(t *testing.T) {
			dir := t.TempDir()
			st := OpenWithOptions(Options{Policy: policy, Dir: dir, Keyring: newKeyring()})
			want := api.Session{UID: "uid", AccessToken: "token", RefreshToken: "refresh", SavedAt: time.Unix(10, 0).UTC()}
			if err := st.SaveSession(want); err != nil {
				t.Fatal(err)
			}
			if err := st.SaveSeed([]byte{1, 2, 3}); err != nil {
				t.Fatal(err)
			}
			got, err := st.LoadSession()
			if err != nil || !reflect.DeepEqual(got, &want) {
				t.Fatal("session did not round trip")
			}
			seed, err := st.LoadSeed()
			if err != nil || !bytes.Equal(seed, []byte{1, 2, 3}) {
				t.Fatal("seed did not round trip")
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if entry.Name() != ".credentials.lock" {
					t.Fatal("keyring mode created a credential file")
				}
			}
			if err := st.Clear(); err != nil {
				t.Fatal(err)
			}
			if _, err := st.LoadSeed(); !errors.Is(err, ErrNotFound) {
				t.Fatalf("load after clear = %v", err)
			}
		})
	}
}

func TestBackendPolicy(t *testing.T) {
	for _, policy := range []string{"", "auto", "keyring", "file", "invalid"} {
		t.Run(policy, func(t *testing.T) {
			dir := t.TempDir()
			kr := newKeyring()
			kr.failure = errors.New("locked with secret-access-token")
			st := OpenWithOptions(Options{Policy: policy, Dir: dir, Keyring: kr})
			err := st.SaveSession(api.Session{AccessToken: "token"})
			want := ErrUnavailable
			if policy == "invalid" {
				want = ErrInvalidPolicy
			}
			if policy == "file" {
				if err != nil {
					t.Fatal(err)
				}
				if info := BackendInfo(st); info.Backend != "file" || !info.Plaintext {
					t.Fatalf("info = %+v", info)
				}
			} else {
				if !errors.Is(err, want) {
					t.Fatalf("save = %v", err)
				}
				if strings.Contains(err.Error(), "secret-access-token") {
					t.Fatal("backend error leaked secret")
				}
				if _, err := os.Stat(filepath.Join(dir, "session.json")); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("plaintext fallback")
				}
			}
		})
	}
}

func TestMissingAndUnavailableAreDistinct(t *testing.T) {
	kr := newKeyring()
	st := OpenWithOptions(Options{Dir: t.TempDir(), Keyring: kr})
	if _, err := st.LoadSeed(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing = %v", err)
	}
	if err := Check(st); err != nil {
		t.Fatal(err)
	}
	for _, failure := range []string{"locked", "D-Bus unavailable", "unlock canceled"} {
		kr.failure = errors.New(failure + " secret-access-token")
		if _, err := st.LoadSeed(); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNotFound) {
			t.Fatalf("failure = %v", err)
		}
		if err := st.SaveSeed([]byte{9}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("save after failed read = %v", err)
		}
		if err := Check(st); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("check = %v", err)
		}
	}
}

func TestExistingFilesRemainUsableWithoutWriteConsent(t *testing.T) {
	dir := t.TempDir()
	files := NewFileStore(dir)
	if err := files.SaveSession(api.Session{UID: "legacy"}); err != nil {
		t.Fatal(err)
	}
	if err := files.SaveSeed([]byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	kr := newKeyring()
	kr.failure = errors.New("service unavailable")
	st := OpenWithOptions(Options{Dir: dir, Keyring: kr})
	if session, err := st.LoadSession(); err != nil || session.UID != "legacy" {
		t.Fatal("legacy session unavailable")
	}
	if seed, err := st.LoadSeed(); err != nil || !bytes.Equal(seed, []byte{1, 2, 3}) {
		t.Fatal("legacy identity unavailable")
	}
	if err := st.SaveSession(api.Session{UID: "new"}); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if session, _ := files.LoadSession(); session.UID != "legacy" {
		t.Fatal("legacy session overwritten")
	}
	if !BackendInfo(st).LegacyFiles {
		t.Fatal("legacy files not reported")
	}
	strict := OpenWithOptions(Options{Policy: "keyring", Dir: dir, Keyring: kr})
	if _, err := strict.LoadSeed(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("explicit keyring = %v", err)
	}
}

func legacyPair(t *testing.T) (string, *FileStore) {
	t.Helper()
	dir := t.TempDir()
	files := NewFileStore(dir)
	if err := files.SaveSession(api.Session{UID: "legacy", AccessToken: "secret-access-token"}); err != nil {
		t.Fatal(err)
	}
	if err := files.SaveSeed([]byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	return dir, files
}

func TestMigrationRetriesPartialCopy(t *testing.T) {
	dir, files := legacyPair(t)
	kr := newKeyring()
	kr.failSet = seedAccount
	st := OpenWithOptions(Options{Dir: dir, Keyring: kr})
	if err := Migrate(st); !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "secret-access-token") {
		t.Fatalf("migrate = %v", err)
	}
	if _, err := files.LoadSession(); err != nil {
		t.Fatal("session source removed before seed verified")
	}
	if _, err := files.LoadSeed(); err != nil {
		t.Fatal("seed source removed before verification")
	}
	if kr.values[sessionAccount] == "" {
		t.Fatal("test did not reach partial copy")
	}
	kr.failSet = ""
	if err := Migrate(st); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(st); err != nil {
		t.Fatal("repeated migration failed", err)
	}
	if _, err := files.LoadSession(); !errors.Is(err, ErrNotFound) {
		t.Fatal("session source retained")
	}
	if _, err := files.LoadSeed(); !errors.Is(err, ErrNotFound) {
		t.Fatal("seed source retained")
	}
	if seed, err := st.LoadSeed(); err != nil || !bytes.Equal(seed, []byte{1, 2, 3}) {
		t.Fatal("migration changed identity")
	}
}

func TestMigrationPreservesSourcesOnReadbackFailure(t *testing.T) {
	dir, files := legacyPair(t)
	kr := newKeyring()
	// A successful write followed by an unreadable destination must retain
	// both sources, including the already verified session.
	kr.failRead = seedAccount
	st := OpenWithOptions(Options{Dir: dir, Keyring: kr})
	if err := Migrate(st); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("migrate = %v", err)
	}
	if _, err := files.LoadSession(); err != nil {
		t.Fatal("session source lost")
	}
	if _, err := files.LoadSeed(); err != nil {
		t.Fatal("seed source lost")
	}
	kr.failRead = ""
	if err := Migrate(st); err != nil {
		t.Fatal("retry failed", err)
	}
}

func TestMigrationUnavailablePreservesIdentity(t *testing.T) {
	for _, failure := range []string{"locked", "unavailable"} {
		t.Run(failure, func(t *testing.T) {
			dir, files := legacyPair(t)
			kr := newKeyring()
			kr.failure = errors.New(failure)
			st := OpenWithOptions(Options{Dir: dir, Keyring: kr})
			if err := Migrate(st); !errors.Is(err, ErrUnavailable) {
				t.Fatal(err)
			}
			if _, err := files.LoadSession(); err != nil {
				t.Fatal("source lost")
			}
			if err := st.SaveSeed([]byte{9}); !errors.Is(err, ErrUnavailable) {
				t.Fatal("seed replaced on failure")
			}
			kr.failure = nil
			if err := st.SaveSeed([]byte{9}); !errors.Is(err, ErrConflict) {
				t.Fatal("legacy seed replaced")
			}
			if err := Migrate(st); err != nil {
				t.Fatal("retry failed", err)
			}
		})
	}
}

func TestClearAttemptsAllBackendsAfterFailure(t *testing.T) {
	dir, _ := legacyPair(t)
	kr := newKeyring()
	kr.values[sessionAccount], kr.values[seedAccount] = "session", "seed"
	kr.failDelete = sessionAccount
	if err := os.WriteFile(filepath.Join(dir, "session.json.tmp"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := OpenWithOptions(Options{Policy: "file", Dir: dir, Keyring: kr})
	if err := st.Clear(); !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "secret-access-token") {
		t.Fatalf("clear = %v", err)
	}
	if len(kr.deleted) != 2 || kr.values[seedAccount] != "" {
		t.Fatal("clear skipped second keyring entry")
	}
	for _, name := range []string{"session.json", "seed.json", "session.json.tmp"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("clear retained %s", name)
		}
	}
	kr.failDelete = ""
	if err := st.Clear(); err != nil {
		t.Fatal("retry failed", err)
	}
}

func TestFileClearContinuesAfterFailure(t *testing.T) {
	dir, files := legacyPair(t)
	if err := os.Remove(filepath.Join(dir, "session.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "session.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "session.json", "child"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := files.Clear(); !errors.Is(err, ErrUnavailable) {
		t.Fatal("expected partial failure")
	}
	if _, err := files.LoadSeed(); !errors.Is(err, ErrNotFound) {
		t.Fatal("file clear skipped seed")
	}
}

func TestCorruptCredentialsDoNotBecomeMissing(t *testing.T) {
	dir := t.TempDir()
	kr := newKeyring()
	st := OpenWithOptions(Options{Dir: dir, Keyring: kr})
	kr.values[seedAccount] = `"not-valid-base64-secret-access-token"`
	if _, err := st.LoadSeed(); !errors.Is(err, ErrInvalidData) {
		t.Fatalf("load = %v", err)
	}
	if err := st.SaveSeed([]byte{9}); !errors.Is(err, ErrInvalidData) {
		t.Fatalf("replacement = %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "session.json"), []byte(`{"secret-access-token":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(st); !errors.Is(err, ErrInvalidData) || strings.Contains(err.Error(), "secret-access-token") {
		t.Fatalf("migrate = %v", err)
	}
}

func TestKeyringTimeoutIsBounded(t *testing.T) {
	kr := newKeyring()
	kr.block = true
	st := OpenWithOptions(Options{Dir: t.TempDir(), Keyring: kr, Timeout: 20 * time.Millisecond})
	started := time.Now()
	if _, err := st.LoadSeed(); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if err := st.Clear(); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("operations exceeded deadline: %s", elapsed)
	}
	if len(kr.deleted) != 2 {
		t.Fatal("timeout prevented second deletion attempt")
	}
}

func TestProcessKeyringCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (processKeyring{}).Get(ctx, keyringService, seedAccount); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestProcessKeyringMissingBus(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux Secret Service integration")
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/does-not-exist/pvpn-test-bus")
	st := OpenWithOptions(Options{Dir: t.TempDir()})
	if err := Check(st); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing bus = %v", err)
	}
}
