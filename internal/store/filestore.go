package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"proton_vpn_tui/internal/api"
)

type FileStore struct{ dir string }

func NewFileStore(dir string) *FileStore { return &FileStore{dir: dir} }

func (s *FileStore) SaveSession(sess api.Session) error {
	return writeJSON(filepath.Join(s.dir, "session.json"), sess)
}

func (s *FileStore) LoadSession() (*api.Session, error) {
	var sess api.Session
	if err := readJSON(filepath.Join(s.dir, "session.json"), &sess); err != nil {
		return nil, err
	}
	return &sess, nil
}

func (s *FileStore) SaveSeed(seed []byte) error {
	return writeJSON(filepath.Join(s.dir, "seed.json"), struct {
		Seed []byte `json:"seed"`
	}{Seed: seed})
}

func (s *FileStore) LoadSeed() ([]byte, error) {
	var v struct {
		Seed []byte `json:"seed"`
	}
	if err := readJSON(filepath.Join(s.dir, "seed.json"), &v); err != nil {
		return nil, err
	}
	return v.Seed, nil
}

func (s *FileStore) Clear() error {
	if err := os.Remove(filepath.Join(s.dir, "session.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(filepath.Join(s.dir, "seed.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(f).Encode(v)
	closeErr := f.Close()
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return closeErr
	}
	return os.Rename(tmp, path)
}

func readJSON(path string, v any) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	defer f.Close()
	return json.NewDecoder(f).Decode(v)
}
