package store

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"proton_vpn_tui/internal/api"
)

type FileStore struct{ dir string }

// NewFileStore explicitly opts into plaintext storage with mode 0600.
func NewFileStore(dir string) *FileStore { return &FileStore{dir: dir} }

func (s *FileStore) SaveSession(sess api.Session) error {
	unlock, err := lockCredentials(s.dir)
	if err != nil {
		return err
	}
	defer unlock()
	return writeJSON(filepath.Join(s.dir, "session.json"), sess)
}

func (s *FileStore) LoadSession() (*api.Session, error) {
	var sess *api.Session
	if err := readJSON(filepath.Join(s.dir, "session.json"), &sess); err != nil {
		return nil, err
	}
	if sess == nil {
		return nil, ErrInvalidData
	}
	return sess, nil
}

func (s *FileStore) SaveSeed(seed []byte) error {
	if len(seed) == 0 {
		return ErrInvalidData
	}
	unlock, err := lockCredentials(s.dir)
	if err != nil {
		return err
	}
	defer unlock()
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
	if len(v.Seed) == 0 {
		return nil, ErrInvalidData
	}
	return v.Seed, nil
}

func (s *FileStore) hasCredentials() bool {
	for _, name := range []string{"session.json", "seed.json"} {
		if _, err := os.Stat(filepath.Join(s.dir, name)); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	files, err := s.crashFiles()
	return err != nil || len(files) != 0
}

func (s *FileStore) crashFiles() ([]string, error) {
	var files []string
	for _, name := range []string{"session.json", "seed.json"} {
		path := filepath.Join(s.dir, name+".tmp")
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			if err != nil {
				return nil, ErrUnavailable
			}
			files = append(files, path)
		}
		matches, err := filepath.Glob(filepath.Join(s.dir, "."+name+"-*"))
		if err != nil {
			return nil, ErrUnavailable
		}
		files = append(files, matches...)
	}
	return files, nil
}

func (s *FileStore) Clear() error {
	if _, err := os.Stat(s.dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	unlock, err := lockCredentials(s.dir)
	if err != nil {
		return err
	}
	defer unlock()
	return s.clearLocked()
}

func (s *FileStore) clearLocked() error {
	var errs []error
	for _, name := range []string{"session.json", "seed.json"} {
		paths := []string{filepath.Join(s.dir, name), filepath.Join(s.dir, name+".tmp")}
		stale, err := filepath.Glob(filepath.Join(s.dir, "."+name+"-*"))
		if err != nil {
			errs = append(errs, ErrUnavailable)
		}
		paths = append(paths, stale...)
		for _, path := range paths {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, ErrUnavailable)
			}
		}
	}
	return errors.Join(errs...)
}

func writeJSON(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return ErrInvalidData
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return ErrUnavailable
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return ErrUnavailable
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_, writeErr := f.Write(data)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return ErrUnavailable
	}
	if os.Rename(tmp, path) != nil {
		return ErrUnavailable
	}
	return nil
}

func readJSON(path string, v any) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return ErrUnavailable
	}
	defer f.Close()
	decoder := json.NewDecoder(io.LimitReader(f, 1<<20))
	if decoder.Decode(v) != nil {
		return ErrInvalidData
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return ErrInvalidData
	}
	return nil
}
