package vpn

import (
	"errors"
	"fmt"
	"strings"

	"proton_vpn_tui/internal/api"
	pvpncrypto "proton_vpn_tui/internal/crypto"
)

type WireGuardConfig struct {
	PrivateKey, PeerPublicKey, Endpoint string
	Addresses, DNS, AllowedIPs          []string
	MTU, FwMark, PersistentKeepalive    int
	ServerName                          string
	// ExitIP, ExitCity, ExitCountry, ServerLoad and Features describe the
	// chosen server at connect time so the engine can report them in
	// ConnectionStatus. Features holds the api.ServerFeatures bitmask as a
	// plain int to keep this package decoupled from the api types.
	ExitIP      string
	ExitCity    string
	ExitCountry string
	ServerLoad  int
	Features    int
}

type Options struct {
	// Addresses is the preferred multi-address override. Address remains for
	// compatibility with callers that provide a single custom address.
	Addresses  []string
	Address    string
	DNS        []string
	AllowedIPs []string
	Port       int
	MTU        int
	FwMark     int
}

func BuildConfig(kp pvpncrypto.KeyPair, logical api.LogicalServer, phys api.PhysicalServer, opts Options) (WireGuardConfig, error) {
	if phys.Status != 1 {
		phys = api.PhysicalServer{}
		for _, candidate := range logical.Servers {
			if candidate.Status == 1 {
				phys = candidate
				break
			}
		}
	}
	if phys.EntryIP == "" || phys.X25519PublicKey == "" {
		return WireGuardConfig{}, errors.New("no online physical server with WireGuard key")
	}
	addresses := append([]string(nil), opts.Addresses...)
	defaultIPv6 := len(addresses) == 0 && opts.Address == "" && logical.Features&api.FeatureIPv6 != 0
	if len(addresses) == 0 {
		if opts.Address != "" {
			addresses = []string{opts.Address}
		} else {
			addresses = []string{"10.2.0.2/32"}
			if defaultIPv6 {
				addresses = append(addresses, "2a07:b944::2:2/128")
			}
		}
	}
	if len(opts.DNS) == 0 {
		opts.DNS = []string{"10.2.0.1"}
		if defaultIPv6 {
			opts.DNS = append(opts.DNS, "2a07:b944::2:1")
		}
	}
	if len(opts.AllowedIPs) == 0 {
		opts.AllowedIPs = []string{"0.0.0.0/0"}
		if defaultIPv6 {
			opts.AllowedIPs = append(opts.AllowedIPs, "::/0")
		}
	}
	if opts.Port == 0 {
		opts.Port = 51820
	}
	if opts.MTU == 0 {
		opts.MTU = 1420
	}
	if opts.FwMark == 0 {
		opts.FwMark = 0xca6c
	}
	return WireGuardConfig{
		PrivateKey:          kp.WGPrivateBase64(),
		Addresses:           addresses,
		DNS:                 opts.DNS,
		PeerPublicKey:       phys.X25519PublicKey,
		Endpoint:            fmt.Sprintf("%s:%d", phys.EntryIP, opts.Port),
		AllowedIPs:          opts.AllowedIPs,
		MTU:                 opts.MTU,
		FwMark:              opts.FwMark,
		PersistentKeepalive: 25,
		ServerName:          logical.Name,
		ExitIP:              phys.ExitIP,
		ExitCity:            logical.City,
		ExitCountry:         logical.ExitCountry,
		ServerLoad:          logical.Load,
		Features:            int(logical.Features),
	}, nil
}

func (c WireGuardConfig) RenderQuick() string {
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s
DNS = %s
MTU = %d
FwMark = %d

[Peer]
PublicKey = %s
AllowedIPs = %s
Endpoint = %s
PersistentKeepalive = %d
`, c.PrivateKey, strings.Join(c.Addresses, ", "), strings.Join(c.DNS, ", "), c.MTU, c.FwMark, c.PeerPublicKey, strings.Join(c.AllowedIPs, ", "), c.Endpoint, c.PersistentKeepalive)
}
