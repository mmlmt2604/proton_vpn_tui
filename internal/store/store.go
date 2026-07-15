package store

import (
	"errors"
	"os"
	"path/filepath"

	"proton_vpn_tui/internal/api"
)

var ErrNotFound = errors.New("not found")

type Store interface {
	SaveSession(api.Session) error
	LoadSession() (*api.Session, error)
	SaveSeed([]byte) error
	LoadSeed() ([]byte, error)
	Clear() error
}

func Open() Store {
	return NewFileStore(DefaultDir())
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
