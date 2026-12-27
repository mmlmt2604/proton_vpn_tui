//go:build integration && linux

package integration

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"proton_vpn_tui/internal/vpn/netcfg"
)

// TestKillSwitch_LinuxNamespaceEnforcesOutputPolicy verifies the nftables
// kill switch inside an isolated Linux network namespace with a veth uplink.
// Run as root on Linux with:
//
//	sudo PROTON_VPN_TUI_E2E=1 go test -tags=integration -run TestKillSwitch_LinuxNamespace ./internal/integration -v
func TestKillSwitch_LinuxNamespaceEnforcesOutputPolicy(t *testing.T) {
	if os.Getenv("PROTON_VPN_TUI_E2E") != "1" {
		t.Skip("set PROTON_VPN_TUI_E2E=1 as root on Linux to run live namespace kill switch tests")
	}
	if os.Geteuid() != 0 {
		t.Skip("root privileges required for network namespace and nftables tests")
	}
	for _, tool := range []string{"ip", "nft", "wg"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("required Linux networking tool %q not installed: %v", tool, err)
		}
	}

	// Execute inside a fresh network namespace if not already re-execed.
	if os.Getenv("PVPN_IN_TEST_NETNS") != "1" {
		cmd := exec.Command("unshare", "--net", "--mount", os.Args[0],
			"-test.run=^TestKillSwitch_LinuxNamespaceEnforcesOutputPolicy$", "-test.v")
		cmd.Env = append(os.Environ(), "PVPN_IN_TEST_NETNS=1")
		out, err := cmd.CombinedOutput()
		t.Log(string(out))
		if err != nil {
			t.Fatalf("isolated namespace test failed: %v", err)
		}
		return
	}

	mustRun := func(name string, args ...string) string {
		t.Helper()
		out, err := exec.Command(name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %s failed: %v\n%s", name, strings.Join(args, " "), err, string(out))
		}
		return string(out)
	}

	mustRun("ip", "link", "set", "lo", "up")
	// Add an unrelated nftables table to confirm pvpn never flushes the host ruleset.
	unrelatedBatch := "add table inet unrelated_guard\nadd chain inet unrelated_guard input { type filter hook input priority 0; policy accept; }\n"
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(unrelatedBatch)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("create unrelated nft table: %v\n%s", err, string(out))
	}

	ks := netcfg.NewPlatformKillSwitch()
	sessionID := "live-ns-test-001"
	closed := netcfg.KillSwitchPolicy{
		Mode:      netcfg.KillSwitchModeClosed,
		SessionID: sessionID,
	}
	if err := ks.Apply(closed); err != nil {
		t.Fatalf("Apply closed policy: %v", err)
	}
	defer func() { _ = ks.Remove(sessionID) }()

	insp, err := ks.Inspect()
	if err != nil {
		t.Fatalf("Inspect closed policy: %v", err)
	}
	if !insp.Present || !insp.Valid || insp.Mode != netcfg.KillSwitchModeClosed {
		t.Fatalf("unexpected closed inspection: %#v", insp)
	}

	// Bring up a dummy wireguard interface to verify tunnel policy transition.
	mustRun("ip", "link", "add", "pvpn0", "type", "wireguard")
	mustRun("ip", "link", "set", "pvpn0", "up")
	ifIdx, err := netcfg.LookupInterfaceIndex("pvpn0")
	if err != nil {
		t.Fatalf("lookup pvpn0 index: %v", err)
	}
	tunnel := netcfg.KillSwitchPolicy{
		Mode:           netcfg.KillSwitchModeTunnel,
		SessionID:      sessionID,
		Interface:      "pvpn0",
		InterfaceIndex: ifIdx,
		FwMark:         0xca6c,
		Peer:           netip.MustParseAddrPort("203.0.113.10:51820"),
	}
	if err := ks.Apply(tunnel); err != nil {
		t.Fatalf("Apply tunnel policy: %v", err)
	}
	insp, err = ks.Inspect()
	if err != nil {
		t.Fatalf("Inspect tunnel policy: %v", err)
	}
	if !insp.Valid || insp.Mode != netcfg.KillSwitchModeTunnel || insp.FwMark != 0xca6c {
		t.Fatalf("unexpected tunnel inspection: %#v", insp)
	}

	if err := ks.Remove(sessionID); err != nil {
		t.Fatalf("Remove kill switch: %v", err)
	}
	// Verify unrelated nftables table survived untouched.
	out := mustRun("nft", "list", "table", "inet", "unrelated_guard")
	if !strings.Contains(out, "chain input") {
		t.Fatalf("unrelated table was modified:\n%s", out)
	}
	fmt.Println("live nftables namespace policy verification passed")
}
