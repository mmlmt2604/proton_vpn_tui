package protection

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const ownerPrefix = "pvpn-owner:"

func (m *Manager) readOwner() (string, error) {
	path := m.ConfigPath + ".owner"
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("%w: read installation identity: %w", ErrOwnership, err)
	}
	if !info.Mode().IsRegular() || info.Size() != 33 {
		return "", fmt.Errorf("%w: invalid installation identity at %s", ErrOwnership, path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%w: read installation identity: %w", ErrOwnership, err)
	}
	token := strings.TrimSuffix(string(data), "\n")
	decoded, err := hex.DecodeString(token)
	if err != nil || len(decoded) != 16 {
		return "", fmt.Errorf("%w: invalid installation identity at %s", ErrOwnership, path)
	}
	return token, nil
}

func (m *Manager) ensureOwner() (string, error) {
	token, err := m.readOwner()
	if err != nil || token != "" {
		return token, err
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	token = hex.EncodeToString(random[:])
	path := m.ConfigPath + ".owner"
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", err
	}
	// Publish a complete file by hard link: a crash never leaves a partial
	// identity, and a concurrent writer is never overwritten.
	f, err := os.CreateTemp(filepath.Dir(path), ".owner-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.WriteString(token + "\n")
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return "", err
	}
	if err := os.Link(f.Name(), path); errors.Is(err, os.ErrExist) {
		return m.readOwner()
	} else if err != nil {
		return "", err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return "", err
	}
	return token, nil
}

// markerOwner reads the installation token stamped on the owned table's rule
// comments. The kernel does not round-trip table or chain comments, but rule
// comments survive, so ownership lives there.
func markerOwner(doc nftDocument) (string, bool) {
	for _, entry := range doc.NFTables {
		rule, ok := entry["rule"].(map[string]any)
		if !ok {
			continue
		}
		comment, _ := rule["comment"].(string)
		if strings.HasPrefix(comment, ownerPrefix) {
			return strings.TrimPrefix(comment, ownerPrefix), true
		}
	}
	return "", false
}

// verifyOwner compares a table's stamped token against this installation's
// identity file. A missing identity, or a table with no verifiable owner, is a
// foreign enforcement decision that must never be deleted or replaced.
func (m *Manager) verifyOwner(stamped string) (string, error) {
	token, err := m.readOwner()
	if err != nil {
		return "", err
	}
	if token == "" || stamped != token {
		return "", fmt.Errorf("%w: table inet %s belongs to another installation or has no verifiable owner; disable protection from its owning distribution before enabling it here", ErrOwnership, Table)
	}
	return token, nil
}
