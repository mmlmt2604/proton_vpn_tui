package platform

import "testing"

func TestDetectFirewall(t *testing.T) {
	if got := DetectFirewall("iptables v1.8.10 (nf_tables)", true); got != FirewallNftables {
		t.Fatalf("got %s", got)
	}
	if got := DetectFirewall("iptables v1.8.10 (legacy)", false); got != FirewallIptablesLegacy {
		t.Fatalf("got %s", got)
	}
}
