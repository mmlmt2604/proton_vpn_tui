package main

import (
	"testing"

	"proton_vpn_tui/internal/api"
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

func TestRunUnknownCommand(t *testing.T) {
	if code := run([]string{"pvpn", "bogus"}, &discard{}); code != 2 {
		t.Fatalf("exit code = %d", code)
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
