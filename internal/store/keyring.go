package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"proton_vpn_tui/internal/api"
)

const (
	keyringService = "proton-vpn-tui"
	sessionAccount = "session"
	seedAccount    = "seed"
)

func (s *credentialStore) get(ctx context.Context, account string) (string, error) {
	value, err := s.keyring.Get(ctx, keyringService, account)
	return value, keyringError(err)
}

func keyringError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrNotFound) {
		return ErrNotFound
	}
	return ErrUnavailable
}

func encode(value any) string {
	data, _ := json.Marshal(value)
	return string(data)
}

func decodeSession(value string) (*api.Session, error) {
	var session *api.Session
	if json.Unmarshal([]byte(value), &session) != nil || session == nil {
		return nil, ErrInvalidData
	}
	return session, nil
}

func decodeSeed(value string) ([]byte, error) {
	var seed []byte
	if json.Unmarshal([]byte(value), &seed) != nil || len(seed) == 0 {
		return nil, ErrInvalidData
	}
	return seed, nil
}

func (s *credentialStore) LoadSession() (*api.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	if s.policy == "file" {
		return s.files.LoadSession()
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	value, err := s.get(ctx, sessionAccount)
	if err == nil {
		return decodeSession(value)
	}
	if errors.Is(err, ErrNotFound) || s.policy == "auto" {
		legacy, legacyErr := s.files.LoadSession()
		if legacyErr == nil || !errors.Is(legacyErr, ErrNotFound) {
			return legacy, legacyErr
		}
	}
	return nil, err
}

func (s *credentialStore) LoadSeed() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	if s.policy == "file" {
		return s.files.LoadSeed()
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	value, err := s.get(ctx, seedAccount)
	if err == nil {
		seed, err := decodeSeed(value)
		if err != nil {
			return nil, err
		}
		legacy, err := s.files.LoadSeed()
		if err == nil && !bytes.Equal(legacy, seed) {
			return nil, ErrConflict
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		return seed, nil
	}
	if errors.Is(err, ErrNotFound) || s.policy == "auto" {
		legacy, legacyErr := s.files.LoadSeed()
		if legacyErr == nil || !errors.Is(legacyErr, ErrNotFound) {
			return legacy, legacyErr
		}
	}
	return nil, err
}

func (s *credentialStore) SaveSession(session api.Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	if s.policy == "file" {
		return s.files.SaveSession(session)
	}
	value, err := json.Marshal(session)
	if err != nil {
		return ErrInvalidData
	}
	unlock, err := lockCredentials(s.files.dir)
	if err != nil {
		return err
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	return keyringError(s.keyring.Set(ctx, keyringService, sessionAccount, string(value)))
}

func (s *credentialStore) SaveSeed(seed []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	if len(seed) == 0 {
		return ErrInvalidData
	}
	if s.policy == "file" {
		return s.files.SaveSeed(seed)
	}
	unlock, err := lockCredentials(s.files.dir)
	if err != nil {
		return err
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	// A failed read must never authorize replacing the signing identity, even
	// for callers that incorrectly generate a seed on every load error.
	value, err := s.get(ctx, seedAccount)
	if err == nil {
		existing, err := decodeSeed(value)
		if err != nil {
			return err
		}
		if !bytes.Equal(existing, seed) {
			return ErrConflict
		}
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	legacy, err := s.files.LoadSeed()
	if err == nil && !bytes.Equal(legacy, seed) {
		return ErrConflict
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	return keyringError(s.keyring.Set(ctx, keyringService, seedAccount, encode(seed)))
}

func (s *credentialStore) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	var errs []error
	unlock, err := lockCredentials(s.files.dir)
	if err != nil {
		return err
	}
	defer unlock()
	// Each deletion has a fresh budget so an unavailable first item cannot
	// prevent attempting the second. Clear also removes legacy crash files.
	for _, account := range []string{sessionAccount, seedAccount} {
		ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
		err := keyringError(s.keyring.Delete(ctx, keyringService, account))
		cancel()
		if err != nil && !errors.Is(err, ErrNotFound) {
			errs = append(errs, err)
		}
	}
	errs = append(errs, s.files.clearLocked())
	return errors.Join(errs...)
}

func (s *credentialStore) migrate() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	if s.policy == "file" {
		return ErrInvalidPolicy
	}
	if !s.files.hasCredentials() {
		return nil
	}
	unlock, err := lockCredentials(s.files.dir)
	if err != nil {
		return err
	}
	defer unlock()
	crashFiles, err := s.files.crashFiles()
	if err != nil {
		return err
	}
	if len(crashFiles) != 0 {
		return ErrPlaintextRemains
	}
	entries := make(map[string]string)
	session, err := s.files.LoadSession()
	if err == nil {
		entries[sessionAccount] = encode(session)
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	seed, err := s.files.LoadSeed()
	if err == nil {
		entries[seedAccount] = encode(seed)
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	for _, account := range []string{sessionAccount, seedAccount} {
		want, ok := entries[account]
		if !ok {
			continue
		}
		got, err := s.get(ctx, account)
		if errors.Is(err, ErrNotFound) {
			if err := keyringError(s.keyring.Set(ctx, keyringService, account, want)); err != nil {
				return err
			}
		} else if err != nil {
			return err
		} else if got != want {
			return ErrConflict
		}
		got, err = s.get(ctx, account)
		if err != nil {
			return err
		}
		if got != want {
			return ErrConflict
		}
	}
	// Verify the sources too, in case another process refreshed a session
	// during the copy. Never delete a value this migration did not verify.
	if want, ok := entries[sessionAccount]; ok {
		current, err := s.files.LoadSession()
		if err != nil {
			return err
		}
		if encode(current) != want {
			return ErrConflict
		}
	}
	if want, ok := entries[seedAccount]; ok {
		current, err := s.files.LoadSeed()
		if err != nil {
			return err
		}
		if encode(current) != want {
			return ErrConflict
		}
	}
	var errs []error
	for _, account := range []string{sessionAccount, seedAccount} {
		if _, ok := entries[account]; !ok {
			continue
		}
		if err := os.Remove(filepath.Join(s.files.dir, account+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, ErrUnavailable)
		}
	}
	return errors.Join(errs...)
}
