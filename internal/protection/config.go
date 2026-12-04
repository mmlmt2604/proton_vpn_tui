package protection

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

func readConfig(path string) (Config, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return Config{Version: 1}, nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("%w: read intent: %w", ErrConfiguration, err)
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 {
		return Config{}, fmt.Errorf("%w: intent must be a regular file of at most 4096 bytes", ErrConfiguration)
	}
	f, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("%w: open intent: %w", ErrConfiguration, err)
	}
	defer f.Close()
	var wire struct {
		Version int   `json:"version"`
		Enabled *bool `json:"enabled"`
	}
	dec := json.NewDecoder(io.LimitReader(f, 4097))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wire); err != nil {
		return Config{}, fmt.Errorf("%w: decode intent: %w", ErrConfiguration, err)
	}
	if wire.Version != 1 || wire.Enabled == nil {
		return Config{}, fmt.Errorf("%w: intent requires version 1 and an explicit enabled boolean", ErrConfiguration)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return Config{}, fmt.Errorf("%w: trailing intent data", ErrConfiguration)
	}
	return Config{Version: 1, Enabled: *wire.Enabled}, nil
}

func writeConfig(path string, cfg Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("persist protection intent: %w", err)
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".protection-*")
	if err != nil {
		return fmt.Errorf("persist protection intent: %w", err)
	}
	temp := f.Name()
	defer os.Remove(temp)
	if err := json.NewEncoder(f).Encode(cfg); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync protection intent: %w", err)
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		return fmt.Errorf("replace protection intent: %w", err)
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync protection configuration directory: %w", err)
	}
	return nil
}
