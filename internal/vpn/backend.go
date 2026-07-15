package vpn

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"proton_vpn_tui/internal/platform"
)

type Backend interface {
	Up(cfg WireGuardConfig) error
	Down() error
	Stats() (rx, tx int64, lastHandshake time.Time, err error)
	Name() string
}

func SelectBackend(env platform.Env) (Backend, error) {
	if env.Kind == platform.EnvWSL1 {
		return nil, errors.New("WSL1 is not supported")
	}
	if env.KernelWG {
		return newKernelBackend(nil), nil
	}
	if env.HasTUN {
		return newUserspaceBackend(nil), nil
	}
	return nil, errors.New("no WireGuard backend available: missing kernel WireGuard and /dev/net/tun")
}

func RenderUAPI(cfg WireGuardConfig) string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\nfwmark=%d\npublic_key=%s\nendpoint=%s\n", cfg.PrivateKey, cfg.FwMark, cfg.PeerPublicKey, cfg.Endpoint)
	for _, allowed := range cfg.AllowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", allowed)
	}
	return b.String()
}
