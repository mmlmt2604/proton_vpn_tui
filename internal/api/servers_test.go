package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLogicals_ParsesFixture(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Code":1000,"Value":{"LogicalServers":[{"ID":"id1","Name":"NL#42","EntryCountry":"NL","ExitCountry":"NL","City":"Amsterdam","Tier":0,"Features":4,"Load":17,"Score":1.2,"Status":1,"Servers":[{"ID":"p1","Domain":"nl.example","EntryIP":"203.0.113.10","ExitIP":"198.51.100.20","X25519PublicKey":"serverkey","Status":1}]}]}}`))
	}))
	defer srv.Close()
	got, err := NewClient(srv.URL, nil, nil).Logicals(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "NL#42" || got[0].Servers[0].X25519PublicKey != "serverkey" {
		t.Fatalf("parsed = %#v", got)
	}
}

func TestVPNAccount_ParsesNestedVPN(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Code":1000,"VPN":{"PlanName":"vpn2022","PlanTitle":"VPN Plus","MaxTier":2,"MaxConnect":10},"Subscribed":4}`))
	}))
	defer srv.Close()
	got, err := NewClient(srv.URL, nil, nil).VPNAccount(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.MaxTier != 2 || got.PlanName != "vpn2022" || got.PlanTitle != "VPN Plus" || got.MaxConnect != 10 {
		t.Fatalf("parsed = %#v", got)
	}
}

func TestDisplayPlan_MapsInternalCodes(t *testing.T) {
	cases := []struct {
		acct VPNAccount
		want string
	}{
		{VPNAccount{PlanName: "vpn2024", PlanTitle: "VPN Plus"}, "VPN Plus"},
		{VPNAccount{PlanName: "vpn2024"}, "VPN Plus"},
		{VPNAccount{PlanName: "free"}, "Proton Free"},
		{VPNAccount{PlanName: "bundle2022"}, "Proton Unlimited"},
		{VPNAccount{PlanName: "somethingnew"}, "somethingnew"},
		{VPNAccount{}, ""},
	}
	for _, c := range cases {
		if got := c.acct.DisplayPlan(); got != c.want {
			t.Errorf("DisplayPlan(%#v) = %q, want %q", c.acct, got, c.want)
		}
	}
}

func TestUser_ParsesIdentity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != PathUsers {
			t.Fatalf("path = %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"Code":1000,"User":{"ID":"u1","Name":"mike","Email":"miketest084@gmail.com"}}`))
	}))
	defer srv.Close()
	got, err := NewClient(srv.URL, nil, nil).User(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Email != "miketest084@gmail.com" || got.Name != "mike" {
		t.Fatalf("parsed = %#v", got)
	}
}

func TestLocation_ReturnsIP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != PathLocation {
			t.Fatalf("path = %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"Code":1000,"IP":"203.0.113.7","Country":"NL","ISP":"ExampleNet"}`))
	}))
	defer srv.Close()
	got, err := NewClient(srv.URL, nil, nil).Location(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got != "203.0.113.7" {
		t.Fatalf("ip = %q", got)
	}
}

func TestFilter_TierGating(t *testing.T) {
	all := []LogicalServer{{Name: "free", Tier: 0, Status: 1}, {Name: "plus", Tier: 2, Status: 1}}
	got := FilterServers(all, Filter{MaxTier: 0, OnlineOnly: true})
	if len(got) != 1 || got[0].Name != "free" {
		t.Fatalf("got %#v", got)
	}
}

func TestFilter_FeatureMask(t *testing.T) {
	all := []LogicalServer{{Name: "p2p-low", Features: FeatureP2P, Load: 20, Status: 1}, {Name: "plain", Load: 1, Status: 1}}
	got := FilterServers(all, Filter{Feature: FeatureP2P})
	if len(got) != 1 || got[0].Name != "p2p-low" {
		t.Fatalf("got %#v", got)
	}
}
