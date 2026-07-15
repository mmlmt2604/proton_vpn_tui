package vpn

import (
	"testing"

	"proton_vpn_tui/internal/platform"
)

func TestSelectBackend_PrefersKernel(t *testing.T) {
	b, err := SelectBackend(platform.Env{KernelWG: true, HasTUN: true})
	if err != nil {
		t.Fatal(err)
	}
	if b.Name() != "kernel" {
		t.Fatalf("backend = %s", b.Name())
	}
}

func TestSelectBackend_FallbackToTUN(t *testing.T) {
	b, err := SelectBackend(platform.Env{HasTUN: true})
	if err != nil {
		t.Fatal(err)
	}
	if b.Name() != "userspace" {
		t.Fatalf("backend = %s", b.Name())
	}
}

func TestSelectBackend_NeitherAvailable(t *testing.T) {
	if _, err := SelectBackend(platform.Env{}); err == nil {
		t.Fatal("expected error")
	}
}

func TestUAPIRender(t *testing.T) {
	cfg := WireGuardConfig{PrivateKey: "priv", PeerPublicKey: "peer", Endpoint: "203.0.113.10:51820", AllowedIPs: []string{"0.0.0.0/0"}, FwMark: 51820}
	want := "private_key=priv\nfwmark=51820\npublic_key=peer\nendpoint=203.0.113.10:51820\nallowed_ip=0.0.0.0/0\n"
	if got := RenderUAPI(cfg); got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
