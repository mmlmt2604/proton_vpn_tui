package vpn

import (
	"time"

	"proton_vpn_tui/internal/vpn/netcfg"
)

// kernelBackend drives the in-kernel WireGuard module through `ip` and `wg`.
type kernelBackend struct {
	run            Runner
	iface          string
	fwmark         int
	ipv4           bool
	ipv6           bool
	leakProtection bool
}

func newKernelBackend(run Runner) *kernelBackend {
	if run == nil {
		run = osRunner
	}
	return &kernelBackend{run: run, iface: InterfaceName}
}

func (b *kernelBackend) Name() string { return "kernel" }

func (b *kernelBackend) Up(cfg WireGuardConfig) error {
	ipv4, ipv6 := netcfg.RouteFamilies(cfg.AllowedIPs)
	b.SetCleanupConfig(cfg.FwMark, ipv4, ipv6, true)
	// Load the module when it exists but is not yet loaded; ignore failure
	// since it may be built in or auto-loaded by the link add below.
	_, _ = b.run("modprobe", "wireguard")
	// Remove any stale interface left by a previous run that didn't tear down
	// cleanly, otherwise `ip link add` fails with "File exists". Ignore the
	// error: it's expected when no such device exists.
	_, _ = b.run("ip", "link", "del", "dev", b.iface)
	if err := runOne(b.run, "ip", "link", "add", b.iface, "type", "wireguard"); err != nil {
		return err
	}
	if err := configureInterface(b.run, b.iface, cfg); err != nil {
		_, _ = b.run("ip", "link", "del", "dev", b.iface)
		return err
	}
	return nil
}

func (b *kernelBackend) Down() error {
	return teardownInterface(b.run, b.iface, b.fwmark, b.ipv4, b.ipv6, b.leakProtection)
}

func (b *kernelBackend) SetCleanupConfig(fwmark int, ipv4, ipv6, leakProtection bool) {
	b.fwmark, b.ipv4, b.ipv6, b.leakProtection = fwmark, ipv4, ipv6, leakProtection
}

func (b *kernelBackend) Stats() (int64, int64, time.Time, error) {
	return parseStats(b.run, b.iface)
}
