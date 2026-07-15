package platform

import "strings"

const (
	FirewallNftables       FirewallKind = "nftables"
	FirewallIptablesNft    FirewallKind = "iptables-nft"
	FirewallIptablesLegacy FirewallKind = "iptables-legacy"
	FirewallNone           FirewallKind = "none"
)

func DetectFirewall(iptablesVersion string, hasNFTables bool) FirewallKind {
	if hasNFTables {
		return FirewallNftables
	}
	if strings.Contains(iptablesVersion, "nf_tables") {
		return FirewallIptablesNft
	}
	if strings.Contains(iptablesVersion, "legacy") {
		return FirewallIptablesLegacy
	}
	return FirewallNone
}
