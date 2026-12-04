package store

import (
	"os"
	"path/filepath"
	"time"
)

// File writers and migration share an advisory lock across processes. Reads
// use atomic snapshots. The lock contains no credentials and survives crashes.
func lockCredentials(dir string) (func(), error) {
	if os.MkdirAll(dir, 0o700) != nil {
		return nil, ErrUnavailable
	}
	f, err := os.OpenFile(filepath.Join(dir, ".credentials.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, ErrUnavailable
	}
	deadline := time.Now().Add(operationTimeout)
	for {
		ok, err := tryFileLock(f)
		if err != nil {
			f.Close()
			return nil, ErrUnavailable
		}
		if ok {
			return func() { f.Close() }, nil
		}
		if !time.Now().Before(deadline) {
			f.Close()
			return nil, ErrUnavailable
		}
		time.Sleep(10 * time.Millisecond)
	}
}
