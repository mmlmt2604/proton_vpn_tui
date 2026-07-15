package vpn

import (
	"strings"
	"testing"

	"proton_vpn_tui/internal/api"
	pvpncrypto "proton_vpn_tui/internal/crypto"
)

func TestRenderQuick_Golden(t *testing.T) {
	kp, _ := pvpncrypto.FromSeed([]byte("0123456789abcdef0123456789abcdef"))
	cfg := WireGuardConfig{
		PrivateKey:          kp.WGPrivateBase64(),
		Addresses:           []string{"10.2.0.2/32"},
		DNS:                 []string{"10.2.0.1"},
		PeerPublicKey:       "server-public-key",
		Endpoint:            "203.0.113.10:51820",
		AllowedIPs:          []string{"0.0.0.0/0"},
		MTU:                 1420,
		FwMark:              51820,
		PersistentKeepalive: 25,
	}
	want := strings.TrimSpace(`[Interface]
PrivateKey = AHKoYZ68u82Rq82hujiaw25yliiHswGd4zcqVh/ZYlo=
Address = 10.2.0.2/32
DNS = 10.2.0.1
MTU = 1420
FwMark = 51820

[Peer]
PublicKey = server-public-key
AllowedIPs = 0.0.0.0/0
Endpoint = 203.0.113.10:51820
PersistentKeepalive = 25`) + "\n"
	if got := cfg.RenderQuick(); got != want {
		t.Fatalf("RenderQuick() =\n%s\nwant\n%s", got, want)
	}
}

func TestRenderQuick_DualStack(t *testing.T) {
	cfg := testConfig()
	cfg.Addresses = []string{"10.2.0.2/32", "2a07:b944::2/128"}
	cfg.AllowedIPs = []string{"0.0.0.0/0", "::/0"}
	cfg.PersistentKeepalive = 21
	got := cfg.RenderQuick()
	for _, want := range []string{
		"Address = 10.2.0.2/32, 2a07:b944::2/128",
		"AllowedIPs = 0.0.0.0/0, ::/0",
		"PersistentKeepalive = 21",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}
}

func TestBuildConfig_PicksOnlinePhysical(t *testing.T) {
	kp, _ := pvpncrypto.FromSeed([]byte("0123456789abcdef0123456789abcdef"))
	logical := api.LogicalServer{Servers: []api.PhysicalServer{
		{EntryIP: "203.0.113.9", X25519PublicKey: "offline", Status: 0},
		{EntryIP: "203.0.113.10", X25519PublicKey: "online", Status: 1},
	}}
	cfg, err := BuildConfig(kp, logical, api.PhysicalServer{}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PeerPublicKey != "online" || cfg.Endpoint != "203.0.113.10:51820" {
		t.Fatalf("cfg = %#v", cfg)
	}
	if len(cfg.Addresses) != 1 || cfg.Addresses[0] != "10.2.0.2/32" {
		t.Fatalf("Addresses = %q", cfg.Addresses)
	}
	if cfg.PersistentKeepalive != 25 {
		t.Fatalf("PersistentKeepalive = %d", cfg.PersistentKeepalive)
	}
}
