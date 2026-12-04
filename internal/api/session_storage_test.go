package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRefreshReportsStorageFailureBeforeRetry(t *testing.T) {
	storageErr := errors.New("keyring locked")
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == PathAuthRefresh {
			_, _ = w.Write([]byte(`{"Code":1000,"AccessToken":"new","RefreshToken":"new-refresh"}`))
			return
		}
		requests++
		http.Error(w, "expired", http.StatusUnauthorized)
	}))
	defer srv.Close()
	client := NewClient(srv.URL, &Session{AccessToken: "old", RefreshToken: "refresh"}, func(Session) error { return storageErr })
	if err := client.Do(context.Background(), http.MethodGet, "/needs-auth", nil, nil); !errors.Is(err, storageErr) {
		t.Fatalf("error = %v", err)
	}
	if requests != 1 {
		t.Fatalf("retried request after persistence failed: %d", requests)
	}
}
