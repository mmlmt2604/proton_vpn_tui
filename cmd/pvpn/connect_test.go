package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"proton_vpn_tui/internal/api"
	"proton_vpn_tui/internal/store"
)

func testServers() []api.LogicalServer {
	return []api.LogicalServer{
		{Name: "NL#1", ExitCountry: "NL", Tier: 0, Load: 60, Status: 1},
		{Name: "NL#2", ExitCountry: "NL", Tier: 0, Load: 20, Status: 1},
		{Name: "NL#3", ExitCountry: "NL", Tier: 0, Load: 5, Status: 0},
		{Name: "NL#4", ExitCountry: "NL", Tier: 2, Load: 1, Status: 1},
		{Name: "DE#1", ExitCountry: "DE", Tier: 0, Load: 10, Status: 1},
	}
}

func TestPickServer_ExactName(t *testing.T) {
	s, err := pickServer(testServers(), "nl#1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != "NL#1" {
		t.Fatalf("picked %s", s.Name)
	}
}

func TestPickServer_CountryPicksLeastLoadedOnlineInTier(t *testing.T) {
	s, err := pickServer(testServers(), "NL", 0)
	if err != nil {
		t.Fatal(err)
	}
	// NL#3 is offline, NL#4 is above tier; NL#2 has the lowest load left.
	if s.Name != "NL#2" {
		t.Fatalf("picked %s", s.Name)
	}
}

func TestPickServer_PaidTierUnlocks(t *testing.T) {
	s, err := pickServer(testServers(), "NL", 2)
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != "NL#4" {
		t.Fatalf("picked %s", s.Name)
	}
}

func TestPickServer_NoMatch(t *testing.T) {
	if _, err := pickServer(testServers(), "SE", 2); err == nil {
		t.Fatal("expected error")
	}
}

func TestRunConnectStopsWhenVPNAccountCannotBeLoaded(t *testing.T) {
	t.Setenv("PVPN_SECRET_STORE", "file")
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	if err := store.Open().SaveSession(api.Session{AccessToken: "token"}); err != nil {
		t.Fatal(err)
	}

	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.URL.Path != api.PathVPN {
			t.Errorf("unexpected API request %s", r.URL.Path)
		}
		http.Error(w, "account unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	var out bytes.Buffer
	code := runConnect([]string{"--base-url", server.URL, "NL"}, &out)

	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(out.String(), "load VPN account") {
		t.Fatalf("output %q does not identify account loading", out.String())
	}
	if len(paths) != 1 || paths[0] != api.PathVPN {
		t.Fatalf("API paths = %v, want only %q", paths, api.PathVPN)
	}
}

func TestBuildConnectConfigReadsPrerequisitesBeforeRegisteringKey(t *testing.T) {
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case api.PathVPN:
			_, _ = w.Write([]byte(`{"Code":1000,"VPN":{"MaxTier":2}}`))
		case api.PathLogicals:
			_, _ = w.Write([]byte(`{"Code":1000,"Value":{"LogicalServers":[{"Name":"NL#1","ExitCountry":"NL","Tier":2,"Status":1,"Servers":[{"EntryIP":"203.0.113.10","X25519PublicKey":"server-key","Status":1}]}]}}`))
		case api.PathCertificate:
			_, _ = w.Write([]byte(`{"Code":1000,"Value":{"PEM":"cert","SerialNumber":"1"}}`))
		default:
			t.Errorf("unexpected API request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cfg, err := buildConnectConfig(
		context.Background(),
		store.NewFileStore(t.TempDir()),
		api.NewClient(server.URL, &api.Session{AccessToken: "token"}, nil),
		"NL",
	)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServerName != "NL#1" {
		t.Fatalf("server = %q, want NL#1", cfg.ServerName)
	}
	want := []string{api.PathVPN, api.PathLogicals, api.PathCertificate}
	if strings.Join(paths, ",") != strings.Join(want, ",") {
		t.Fatalf("API paths = %v, want %v", paths, want)
	}
}

func TestRunUnknownCommand(t *testing.T) {
	if code := run([]string{"pvpn", "bogus"}, &discard{}); code != 2 {
		t.Fatalf("exit code = %d", code)
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
