package vpn

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"proton_vpn_tui/internal/vpn/netcfg"
)

// InterfaceName is the tunnel device managed by pvpn.
const InterfaceName = "pvpn0"

// DefaultFwMark matches the BuildConfig default so a fresh process (e.g.
// `pvpn disconnect`) can restore routes without having seen the Up config.
const DefaultFwMark = 0xca6c

// Runner executes an external command and returns combined output; tests
// substitute a fake so backends stay unit-testable without root.
type Runner func(name string, args ...string) ([]byte, error)

func osRunner(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

func runOne(run Runner, name string, args ...string) error {
	if out, err := run(name, args...); err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// RenderSetConf renders cfg in `wg setconf` format.
func RenderSetConf(cfg WireGuardConfig) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\n", cfg.PrivateKey)
	if cfg.FwMark != 0 {
		fmt.Fprintf(&b, "FwMark = %d\n", cfg.FwMark)
	}
	fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\nEndpoint = %s\nPersistentKeepalive = %d\n",
		cfg.PeerPublicKey, strings.Join(cfg.AllowedIPs, ", "), cfg.Endpoint, cfg.PersistentKeepalive)
	return b.String()
}

// configureInterface pushes cfg onto an existing WireGuard device and brings
// it up: keys/peer via `wg setconf`, then address, MTU, and policy routes.
func configureInterface(run Runner, iface string, cfg WireGuardConfig) error {
	f, err := os.CreateTemp("", "pvpn-wg-*.conf")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := os.Chmod(f.Name(), 0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.WriteString(RenderSetConf(cfg)); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	steps := [][]string{{"wg", "setconf", iface, f.Name()}}
	for _, raw := range cfg.Addresses {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return fmt.Errorf("parse WireGuard address %q: %w", raw, err)
		}
		family := "-6"
		if prefix.Addr().Is4() {
			family = "-4"
		}
		steps = append(steps, []string{"ip", family, "address", "add", raw, "dev", iface})
	}
	steps = append(steps, []string{"ip", "link", "set", "mtu", strconv.Itoa(cfg.MTU), "up", "dev", iface})
	for _, s := range steps {
		if err := runOne(run, s[0], s[1:]...); err != nil {
			return err
		}
	}
	return netcfg.ApplyRoutes(iface, cfg.FwMark, cfg.AllowedIPs)
}

func teardownInterface(run Runner, iface string, fwmark int, ipv4, ipv6, leakProtection bool) error {
	if fwmark == 0 {
		fwmark = DefaultFwMark
	}
	routeErr := netcfg.RestoreRoutes(iface, fwmark, ipv4, ipv6, leakProtection)
	out, err := run("ip", "link", "del", "dev", iface)
	var linkErr error
	if err != nil && !missingInterfaceState(out) {
		linkErr = fmt.Errorf("ip link del dev %s: %w: %s", iface, err, strings.TrimSpace(string(out)))
	}
	return errors.Join(routeErr, linkErr)
}

func missingInterfaceState(output []byte) bool {
	message := strings.ToLower(string(output))
	return strings.Contains(message, "cannot find device") ||
		(strings.Contains(message, "device") && strings.Contains(message, "does not exist"))
}

// parseStats reads transfer counters and the latest handshake from `wg show`.
func parseStats(run Runner, iface string) (rx, tx int64, lastHandshake time.Time, err error) {
	out, err := run("wg", "show", iface, "transfer")
	if err != nil {
		return 0, 0, time.Time{}, fmt.Errorf("wg show transfer: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if fields := strings.Fields(strings.TrimSpace(string(out))); len(fields) >= 3 {
		rx, _ = strconv.ParseInt(fields[1], 10, 64)
		tx, _ = strconv.ParseInt(fields[2], 10, 64)
	}
	out, err = run("wg", "show", iface, "latest-handshakes")
	if err != nil {
		return rx, tx, time.Time{}, fmt.Errorf("wg show latest-handshakes: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if fields := strings.Fields(strings.TrimSpace(string(out))); len(fields) >= 2 {
		if epoch, perr := strconv.ParseInt(fields[1], 10, 64); perr == nil && epoch > 0 {
			lastHandshake = time.Unix(epoch, 0)
		}
	}
	return rx, tx, lastHandshake, nil
}
