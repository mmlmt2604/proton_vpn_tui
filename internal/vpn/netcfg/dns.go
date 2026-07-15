package netcfg

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"proton_vpn_tui/internal/platform"
)

type DNSStrategy interface {
	Apply(servers []netip.Addr) error
	Restore() error
	Name() string
}

type resolvedDNS struct{}

func (resolvedDNS) Apply(servers []netip.Addr) error {
	args := []string{"dns", "pvpn0"}
	for _, s := range servers {
		args = append(args, s.String())
	}
	if out, err := Run("resolvectl", args...); err != nil {
		return fmt.Errorf("resolvectl dns: %w: %s", err, strings.TrimSpace(string(out)))
	}
	// Route all lookups through the tunnel to avoid DNS leaks.
	if out, err := Run("resolvectl", "domain", "pvpn0", "~."); err != nil {
		return fmt.Errorf("resolvectl domain: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (resolvedDNS) Restore() error {
	// Settings die with the interface; revert is belt-and-braces.
	_, _ = Run("resolvectl", "revert", "pvpn0")
	return nil
}

func (resolvedDNS) Name() string { return "systemd-resolved" }

type FileSwapDNS struct{ root string }

func NewFileSwapDNS(root string) *FileSwapDNS { return &FileSwapDNS{root: root} }
func (d *FileSwapDNS) Name() string           { return "file-swap" }

func (d *FileSwapDNS) Apply(servers []netip.Addr) error {
	resolv := filepath.Join(d.root, "etc", "resolv.conf")
	backup := resolv + ".pvpn-backup"
	if _, err := os.Stat(backup); os.IsNotExist(err) {
		b, err := os.ReadFile(resolv)
		if err != nil {
			return err
		}
		if err := os.WriteFile(backup, b, 0o600); err != nil {
			return err
		}
	}
	lines := make([]string, 0, len(servers))
	for _, s := range servers {
		lines = append(lines, "nameserver "+s.String())
	}
	return os.WriteFile(resolv, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

func (d *FileSwapDNS) Restore() error {
	resolv := filepath.Join(d.root, "etc", "resolv.conf")
	backup := resolv + ".pvpn-backup"
	b, err := os.ReadFile(backup)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := os.WriteFile(resolv, b, 0o644); err != nil {
		return err
	}
	return os.Remove(backup)
}

func SelectDNS(env platform.Env) DNSStrategy {
	if env.ResolvMode == platform.ResolvSystemd {
		return resolvedDNS{}
	}
	return NewFileSwapDNS("/")
}

func ReassertResolvConf(root string, servers []netip.Addr) error {
	return NewFileSwapDNS(root).Apply(servers)
}
