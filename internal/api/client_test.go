package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDo_SetsProtonHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("x-pm-appversion"); got == "" {
			t.Fatalf("missing appversion")
		}
		if got := r.Header.Get("Authorization"); got != "Bearer access" {
			t.Fatalf("Authorization = %q", got)
		}
		if got := r.Header.Get("x-pm-uid"); got != "uid" {
			t.Fatalf("x-pm-uid = %q", got)
		}
		_, _ = w.Write([]byte(`{"Code":1000,"Value":"ok"}`))
	}))
	defer srv.Close()
	c := NewClient(srv.URL, &Session{UID: "uid", AccessToken: "access"}, nil)
	var out string
	if err := c.Do(context.Background(), http.MethodGet, "/ok", nil, &out); err != nil {
		t.Fatal(err)
	}
	if out != "ok" {
		t.Fatalf("out = %q", out)
	}
}

func TestDo_RefreshOn401ThenRetry(t *testing.T) {
	var sawUpdated bool
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/needs-auth":
			calls++
			if calls == 1 {
				http.Error(w, "expired", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"Code":1000,"Value":{"ok":true}}`))
		case PathAuthRefresh:
			_, _ = w.Write([]byte(`{"Code":1000,"AccessToken":"new-access","RefreshToken":"new-refresh","UID":"uid"}`))
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	c := NewClient(srv.URL, &Session{UID: "uid", AccessToken: "old", RefreshToken: "refresh"}, func(Session) error { sawUpdated = true; return nil })
	var out map[string]bool
	if err := c.Do(context.Background(), http.MethodGet, "/needs-auth", nil, &out); err != nil {
		t.Fatal(err)
	}
	if !out["ok"] || !sawUpdated {
		t.Fatalf("retry output=%v sawUpdated=%v", out, sawUpdated)
	}
}

func TestDo_HumanVerificationErr(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Code":9001,"Error":"human verification required"}`))
	}))
	defer srv.Close()
	err := NewClient(srv.URL, nil, nil).Do(context.Background(), http.MethodGet, "/blocked", nil, nil)
	if !errors.Is(err, ErrHumanVerification) {
		t.Fatalf("err = %v, want ErrHumanVerification", err)
	}
}

func TestDo_HumanVerificationOn422(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"Code":9001,"Error":"For security reasons, please complete CAPTCHA","Details":{"HumanVerificationToken":"tok","HumanVerificationMethods":["captcha"],"WebUrl":"https://verify.proton.me/?methods=captcha&token=tok"}}`))
	}))
	defer srv.Close()
	err := NewClient(srv.URL, nil, nil).Do(context.Background(), http.MethodPost, "/auth/v4/sessions", nil, nil)
	if !errors.Is(err, ErrHumanVerification) {
		t.Fatalf("err = %v, want ErrHumanVerification", err)
	}
	var hv *HumanVerificationError
	if !errors.As(err, &hv) {
		t.Fatalf("err = %v, want *HumanVerificationError", err)
	}
	if hv.WebURL != "https://verify.proton.me/?methods=captcha&token=tok" || hv.Token != "tok" {
		t.Fatalf("hv = %+v", hv)
	}
}

func TestDo_HTTPErrorIncludesBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"Code":2027,"Error":"missing Username"}`, http.StatusUnprocessableEntity)
	}))
	defer srv.Close()
	err := NewClient(srv.URL, nil, nil).Do(context.Background(), http.MethodPost, "/bad", map[string]string{}, nil)
	if err == nil || !strings.Contains(err.Error(), "missing Username") {
		t.Fatalf("err = %v, want response body detail", err)
	}
}
