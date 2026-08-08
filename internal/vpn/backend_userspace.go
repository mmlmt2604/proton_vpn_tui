package vpn

import (
	"fmt"
	"time"

	"proton_vpn_tui/internal/vpn/netcfg"
)

// userspaceBackend drives a wireguard-go TUN device. wireguard-go daemonizes
// itself and exits when the device is deleted, so lifecycle management is the
// same `ip`/`wg` command surface as the kernel backend.
type userspaceBackend struct {
	run            Runner
	iface          string
	fwmark         int
	ipv4           bool
	ipv6           bool
	leakProtection bool
}

func newUserspaceBackend(run Runner) *userspaceBackend {
	if run == nil {
		run = osRunner
	}
	return &userspaceBackend{run: run, iface: InterfaceName}
}

func (b *userspaceBackend) Name() string { return "userspace" }

func (b *userspaceBackend) Up(cfg WireGuardConfig) error {
	ipv4, ipv6 := netcfg.RouteFamilies(cfg.AllowedIPs)
	b.SetCleanupConfig(cfg.FwMark, ipv4, ipv6, true)
	// Remove any stale interface left by a previous run that didn't tear down
	// cleanly, otherwise wireguard-go fails to create the device. Ignore the
	// error: it's expected when no such device exists.
	_, _ = b.run("ip", "link", "del", "dev", b.iface)
	if err := runOne(b.run, "wireguard-go", b.iface); err != nil {
		return fmt.Errorf("%w (the userspace backend requires wireguard-go to be installed)", err)
	}
	if err := configureInterface(b.run, b.iface, cfg); err != nil {
		_, _ = b.run("ip", "link", "del", "dev", b.iface)
		return err
	}
	return nil
}

func (b *userspaceBackend) Down() error {
	return teardownInterface(b.run, b.iface, b.fwmark, b.ipv4, b.ipv6, b.leakProtection)
}

func (b *userspaceBackend) SetCleanupConfig(fwmark int, ipv4, ipv6, leakProtection bool) {
	b.fwmark, b.ipv4, b.ipv6, b.leakProtection = fwmark, ipv4, ipv6, leakProtection
}

func (b *userspaceBackend) Stats() (int64, int64, time.Time, error) {
	return parseStats(b.run, b.iface)
}
