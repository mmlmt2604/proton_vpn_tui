package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"proton_vpn_tui/internal/api"
)

var (
	ErrNotFound         = errors.New("credential not found")
	ErrUnavailable      = errors.New("credential storage unavailable; unlock or configure a keyring, or explicitly choose PVPN_SECRET_STORE=file")
	ErrInvalidPolicy    = errors.New("PVPN_SECRET_STORE must be auto, keyring, or file")
	ErrInvalidData      = errors.New("invalid credential data")
	ErrConflict         = errors.New("credential migration conflict; source files preserved")
	ErrPlaintextRemains = errors.New("plaintext credential crash files remain; inspect and recover or remove them before migration")
)

const operationTimeout = time.Second

// Store covers API credentials and the signing seed. Imported VPN profiles have
// their own storage policy in internal/profile.
type Store interface {
	SaveSession(api.Session) error
	LoadSession() (*api.Session, error)
	SaveSeed([]byte) error
	LoadSeed() ([]byte, error)
	Clear() error
}

// Keyring is the injectable boundary. Implementations must stop local work when
// ctx is canceled and return ErrNotFound only for a confirmed missing item.
type Keyring interface {
	Get(ctx context.Context, service, account string) (string, error)
	Set(ctx context.Context, service, account, value string) error
	Delete(ctx context.Context, service, account string) error
}

type Options struct {
	Policy  string
	Dir     string
	Keyring Keyring
	Timeout time.Duration
}

// Info describes policy without contacting or unlocking the keyring. Check
// tests availability separately. LegacyFiles means existing plaintext remains.
type Info struct {
	Policy      string
	Backend     string
	Plaintext   bool
	LegacyFiles bool
}

type credentialStore struct {
	mu      sync.Mutex
	policy  string
	files   *FileStore
	keyring Keyring
	timeout time.Duration
	err     error
}

func Open() Store {
	return OpenWithOptions(Options{Policy: os.Getenv("PVPN_SECRET_STORE"), Dir: DefaultDir()})
}

// OpenWithOptions preserves Open's error-carrying Store contract. Empty policy
// chooses auto, which reads legacy files but never silently writes plaintext.
func OpenWithOptions(opts Options) Store {
	if opts.Policy == "" {
		opts.Policy = "auto"
	}
	if opts.Dir == "" {
		opts.Dir = DefaultDir()
	}
	if opts.Keyring == nil {
		opts.Keyring = processKeyring{}
	}
	if opts.Timeout <= 0 || opts.Timeout > operationTimeout {
		opts.Timeout = operationTimeout
	}
	s := &credentialStore{policy: opts.Policy, files: NewFileStore(opts.Dir), keyring: opts.Keyring, timeout: opts.Timeout}
	if opts.Policy != "auto" && opts.Policy != "keyring" && opts.Policy != "file" {
		s.err = ErrInvalidPolicy
	}
	return s
}

func BackendInfo(st Store) Info {
	s, ok := st.(*credentialStore)
	if !ok {
		if f, ok := st.(*FileStore); ok {
			return Info{Policy: "file", Backend: "file", Plaintext: true, LegacyFiles: f.hasCredentials()}
		}
		return Info{Backend: "unknown"}
	}
	info := Info{Policy: s.policy, Backend: "keyring", LegacyFiles: s.files.hasCredentials()}
	if s.policy == "file" {
		info.Backend, info.Plaintext = "file", true
	}
	if s.err != nil {
		info.Backend = "unavailable"
	}
	return info
}

// Check probes reads without falling back to legacy files or creating entries.
// A missing entry proves that the keyring is reachable and is not an error.
func Check(st Store) error {
	s, ok := st.(*credentialStore)
	if !ok {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	if s.policy == "file" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	for _, account := range []string{sessionAccount, seedAccount} {
		_, err := s.get(ctx, account)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	return nil
}

// Migrate copies and verifies all existing credentials before deleting either
// source file. Conflicting destination values are never overwritten. Retrying
// after a partial copy is safe.
func Migrate(st Store) error {
	s, ok := st.(*credentialStore)
	if !ok {
		return ErrInvalidPolicy
	}
	return s.migrate()
}

func DefaultDir() string {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ".pvpn"
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "pvpn")
}
