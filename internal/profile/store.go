package profile

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

type Store struct {
	dir     string
	install func(string, string) error
}

func NewStore(dir string) *Store {
	return &Store{dir: dir, install: os.Link}
}

func (s *Store) List() ([]Profile, error) {
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		return []Profile{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list profile directory: %w", err)
	}

	profiles := make([]Profile, 0, len(entries))
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".json" || !entry.Type().IsRegular() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("read profile %q: %w", entry.Name(), err)
		}
		var profile Profile
		if err := json.Unmarshal(data, &profile); err != nil {
			return nil, fmt.Errorf("decode profile %q: malformed JSON", entry.Name())
		}
		profiles = append(profiles, profile)
	}

	sort.Slice(profiles, func(i, j int) bool {
		return profiles[i].Name < profiles[j].Name
	})
	return profiles, nil
}

func (s *Store) Save(profile Profile) (Profile, error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return Profile{}, fmt.Errorf("create profile directory: %w", err)
	}
	if err := os.Chmod(s.dir, 0o700); err != nil {
		return Profile{}, fmt.Errorf("secure profile directory: %w", err)
	}

	base := sanitizeName(profile.Name)
	name, suffix, err := s.availableName(base)
	if err != nil {
		return Profile{}, err
	}
	for {
		profile.Name = name
		destination := filepath.Join(s.dir, name+".json")
		err := s.installProfile(profile, destination)
		if err == nil {
			return profile, nil
		}
		if errors.Is(err, os.ErrExist) {
			suffix++
			name = collisionName(base, suffix)
			continue
		}
		return Profile{}, err
	}
}

func (s *Store) installProfile(profile Profile, destination string) error {
	temporary, err := os.CreateTemp(s.dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary profile: %w", err)
	}
	temporaryName := temporary.Name()
	closed := false
	defer func() {
		if !closed {
			_ = temporary.Close()
		}
		_ = os.Remove(temporaryName)
	}()

	if err := temporary.Chmod(0o600); err != nil {
		return fmt.Errorf("secure temporary profile: %w", err)
	}
	if err := json.NewEncoder(temporary).Encode(profile); err != nil {
		return fmt.Errorf("encode profile: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync profile: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close profile: %w", err)
	}
	closed = true
	if err := s.install(temporaryName, destination); err != nil {
		return fmt.Errorf("install profile: %w", err)
	}
	return nil
}

func (s *Store) availableName(base string) (string, int, error) {
	for suffix := 1; ; suffix++ {
		name := collisionName(base, suffix)
		_, err := os.Lstat(filepath.Join(s.dir, name+".json"))
		switch {
		case errors.Is(err, os.ErrNotExist):
			return name, suffix, nil
		case err != nil:
			return "", 0, fmt.Errorf("inspect profile name %q: %w", name, err)
		}
	}
}

func collisionName(base string, suffix int) string {
	if suffix == 1 {
		return base
	}
	return fmt.Sprintf("%s-%d", base, suffix)
}
