package platform

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

type EnvKind string
type ResolvMode string
type FirewallKind string
type WireGuardBackend string
type DNSPlan string

const (
	EnvLinux EnvKind = "linux"
	EnvWSL2  EnvKind = "wsl2"
	EnvWSL1  EnvKind = "wsl1"

	ResolvSystemd        ResolvMode = "systemd-resolved"
	ResolvPlainFile      ResolvMode = "plain-file"
	ResolvWSLGenerated   ResolvMode = "wsl-generated"
	ResolvResolvconf     ResolvMode = "resolvconf"
	ResolvNetworkManager ResolvMode = "network-manager"
	ResolvUnknown        ResolvMode = "unknown"

	FirewallUnknown FirewallKind = "unknown"

	BackendKernel      WireGuardBackend = "kernel"
	BackendUserspace   WireGuardBackend = "userspace"
	BackendUnavailable WireGuardBackend = "unavailable"
	BackendUnsupported WireGuardBackend = "unsupported"

	DNSSystemdResolved DNSPlan = "systemd-resolved"
	DNSFileSwap        DNSPlan = "file-swap"
	DNSUnsupported     DNSPlan = "unsupported"
)

type Env struct {
	Kind        EnvKind          `json:"kind"`
	WSLNetMode  string           `json:"wsl_net_mode,omitempty"`
	HasSystemd  bool             `json:"has_systemd"`
	ResolvMode  ResolvMode       `json:"resolv_mode"`
	Firewall    FirewallKind     `json:"firewall"`
	KernelWG    bool             `json:"kernel_wg"`
	HasTUN      bool             `json:"has_tun"`
	WGBackend   WireGuardBackend `json:"wireguard_backend"`
	DNSStrategy DNSPlan          `json:"dns_strategy"`

	PID1               string         `json:"pid1"`
	Systemd            Capability     `json:"systemd"`
	SessionDBus        Capability     `json:"session_dbus"`
	SecretService      Capability     `json:"secret_service"`
	WindowsInterop     Capability     `json:"windows_interop"`
	Resolver           ResolverReport `json:"resolver"`
	WSLNetModeEvidence string         `json:"wsl_net_mode_evidence,omitempty"`
}

type ExecProbe interface {
	LookPath(name string) (string, error)
	Output(name string, args ...string) ([]byte, error)
}

// OSExecProbe bounds each subprocess, including waits for inherited output pipes.
// A nil stdin prevents a probe from reading the caller's terminal.
type OSExecProbe struct {
	Timeout time.Duration
}

const defaultProbeTimeout = time.Second

func (OSExecProbe) LookPath(name string) (string, error) { return exec.LookPath(name) }
func (OSExecProbe) Getenv(name string) string            { return os.Getenv(name) }
func (p OSExecProbe) Output(name string, args ...string) ([]byte, error) {
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 100 * time.Millisecond
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return out, err
}

func Detect(fsys fs.FS, probe ExecProbe) (Env, error) {
	if probe == nil {
		probe = OSExecProbe{}
	}
	env := Env{Kind: EnvLinux, Firewall: FirewallUnknown}
	osrel := readText(fsys, "proc/sys/kernel/osrelease")
	lower := strings.ToLower(osrel)
	switch {
	case strings.Contains(lower, "microsoft-standard") || strings.Contains(lower, "wsl2"):
		env.Kind = EnvWSL2
		env.WSLNetMode, env.WSLNetModeEvidence = wslNetMode(probe)
	case strings.Contains(lower, "microsoft"):
		env.Kind = EnvWSL1
	}
	env.PID1, env.Systemd = detectSystemd(fsys)
	env.HasSystemd = env.Systemd.Status == CapabilityAvailable
	env.SessionDBus, env.SecretService = detectSessionServices(fsys, probe)
	env.WindowsInterop = detectInterop(fsys, probe, env.Kind)
	env.Resolver = detectResolver(fsys, env.Kind)
	env.ResolvMode = env.Resolver.Owner
	env.KernelWG = exists(fsys, "sys/module/wireguard") ||
		strings.Contains(lower+"\n"+readText(fsys, "proc/modules"), "wireguard") ||
		moduleAvailable(probe)
	env.HasTUN = exists(fsys, "dev/net/tun")
	env.WGBackend = chooseBackend(env)
	env.DNSStrategy = chooseDNS(env)
	return env, nil
}

func UnsupportedError(env Env) error {
	if env.Kind == EnvWSL1 {
		return errors.New("WSL1 is not supported, use WSL2 (`wsl --set-version <distro> 2`)")
	}
	return nil
}

func RuntimeReport(env Env, binary string) map[string]any {
	report := map[string]any{"env": env, "go_version": runtime.Version(), "binary": binary}
	report["diagnostic_notes"] = []string{
		"Capabilities describe observed configuration, not a successful VPN connection or leak-protection test.",
		"Kernel WireGuard detection finds a loaded or installed module; TUN detection checks device presence, not permissions.",
		"Secret Service availability means a service owns org.freedesktop.secrets on the current session bus; it does not prove a collection is unlocked or usable.",
	}
	if env.Kind == EnvWSL2 || env.Kind == EnvWSL1 {
		report["security_scope"] = "This WSL distribution only. Windows applications, other distributions, and host-proxied traffic are not covered by these diagnostics."
		report["wsl_host_checks"] = []string{
			"In Windows PowerShell, run wsl.exe --version and wsl.exe --status to record the host WSL version and configuration.",
			"In Windows PowerShell, run wsl.exe -d <distro> -- /usr/lib/wsl/wslinfo --networking-mode when that utility is supported. If unavailable, leave the effective mode unknown.",
			"In Windows PowerShell, run Get-Content \"$env:USERPROFILE\\.wslconfig\". Inspect networkingMode and dnsTunneling under [wsl2], and dnsTunnelingIpAddress under [experimental]. Configured values alone do not prove the running mode or active DNS tunneling.",
			"Do not assume NAT when wslinfo is unavailable. Resolver addresses alone do not prove DNS tunneling.",
		}
	}
	return report
}

func readText(fsys fs.FS, name string) string {
	b, err := fs.ReadFile(fsys, name)
	if err != nil {
		return ""
	}
	return string(b)
}

func exists(fsys fs.FS, name string) bool {
	_, err := fs.Stat(fsys, name)
	return err == nil
}

// moduleAvailable reports whether the wireguard module exists on disk even if
// not yet loaded (e.g. WSL2 ships CONFIG_WIREGUARD=m); the root helper
// modprobes it on tunnel-up.
func moduleAvailable(probe ExecProbe) bool {
	_, err := probe.Output("modinfo", "wireguard")
	return err == nil
}

func wslNetMode(probe ExecProbe) (string, string) {
	name := "wslinfo"
	if _, err := probe.LookPath(name); err != nil {
		name = "/usr/lib/wsl/wslinfo"
		if _, err := probe.LookPath(name); err != nil {
			return "unknown", "wslinfo is unavailable; check the effective networking mode on the Windows host"
		}
	}
	out, err := probe.Output(name, "--networking-mode")
	if err != nil {
		return "unknown", "wslinfo --networking-mode failed or timed out"
	}
	mode := strings.TrimSpace(strings.ToLower(string(out)))
	switch mode {
	case "nat", "mirrored", "virtioproxy", "none":
		return mode, "reported by wslinfo --networking-mode"
	default:
		return "unknown", "wslinfo --networking-mode returned an unrecognized result"
	}
}

func chooseBackend(env Env) WireGuardBackend {
	if env.Kind == EnvWSL1 {
		return BackendUnsupported
	}
	if env.KernelWG {
		return BackendKernel
	}
	if env.HasTUN {
		return BackendUserspace
	}
	return BackendUnavailable
}

func chooseDNS(env Env) DNSPlan {
	if env.Kind == EnvWSL1 {
		return DNSUnsupported
	}
	if env.ResolvMode == ResolvSystemd {
		return DNSSystemdResolved
	}
	return DNSFileSwap
}

func RootFS() fs.FS { return os.DirFS("/") }
