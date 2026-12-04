package main

import (
	"bytes"
	"errors"
	"testing"

	"proton_vpn_tui/internal/store"
)

type seedFailureStore struct {
	store.Store
	err    error
	writes int
}

func (s *seedFailureStore) LoadSeed() ([]byte, error) { return nil, s.err }
func (s *seedFailureStore) SaveSeed([]byte) error     { s.writes++; return nil }

func TestLoadKeyPairNeverReplacesUnavailableSeed(t *testing.T) {
	failure := errors.New("keyring locked")
	st := &seedFailureStore{err: failure}
	if _, err := loadKeyPair(st); !errors.Is(err, failure) {
		t.Fatalf("error = %v", err)
	}
	if st.writes != 0 {
		t.Fatal("existing identity replaced after storage error")
	}
}

func TestLoadKeyPairCreatesOnlyMissingSeedAndReusesIt(t *testing.T) {
	st := store.NewFileStore(t.TempDir())
	first, err := loadKeyPair(st)
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadKeyPair(st)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Ed25519Priv, second.Ed25519Priv) {
		t.Fatal("identity changed")
	}
}

func TestLoadKeyPairRejectsCorruptSeedWithoutReplacement(t *testing.T) {
	st := store.NewFileStore(t.TempDir())
	if err := st.SaveSeed([]byte("invalid")); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKeyPair(st); err == nil {
		t.Fatal("corrupt seed accepted")
	}
	seed, err := st.LoadSeed()
	if err != nil || string(seed) != "invalid" {
		t.Fatal("corrupt seed silently replaced")
	}
}
