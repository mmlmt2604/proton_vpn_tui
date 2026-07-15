package netcfg

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"proton_vpn_tui/internal/platform"
)

func TestFileSwap_BackupAndRestore(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "etc")
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	resolv := filepath.Join(path, "resolv.conf")
	if err := os.WriteFile(resolv, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d := NewFileSwapDNS(root)
	if err := d.Apply([]netip.Addr{netip.MustParseAddr("10.2.0.1")}); err != nil {
		t.Fatal(err)
	}
	if string(mustRead(t, resolv)) != "nameserver 10.2.0.1\n" {
		t.Fatalf("bad resolv")
	}
	if err := d.Restore(); err != nil {
		t.Fatal(err)
	}
	if string(mustRead(t, resolv)) != "nameserver 1.1.1.1\n" {
		t.Fatalf("not restored")
	}
}

func TestSelectDNS_Matrix(t *testing.T) {
	if SelectDNS(platform.Env{ResolvMode: platform.ResolvSystemd}).Name() != "systemd-resolved" {
		t.Fatal("expected resolved")
	}
	if SelectDNS(platform.Env{Kind: platform.EnvWSL2, ResolvMode: platform.ResolvWSLGenerated}).Name() != "file-swap" {
		t.Fatal("expected file swap")
	}
}

func TestReassertResolvConf(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	resolv := filepath.Join(root, "etc", "resolv.conf")
	if err := os.WriteFile(resolv, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ReassertResolvConf(root, []netip.Addr{netip.MustParseAddr("10.2.0.1")}); err != nil {
		t.Fatal(err)
	}
	if string(mustRead(t, resolv)) != "nameserver 10.2.0.1\n" {
		t.Fatal("not reasserted")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
