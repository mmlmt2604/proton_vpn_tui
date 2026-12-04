package platform

import (
	"io/fs"
	"path"
	"strings"
)

type CapabilityStatus string

const (
	CapabilityAvailable     CapabilityStatus = "available"
	CapabilityUnavailable   CapabilityStatus = "unavailable"
	CapabilityUnknown       CapabilityStatus = "unknown"
	CapabilityNotApplicable CapabilityStatus = "not-applicable"
)

type Capability struct {
	Status   CapabilityStatus `json:"status"`
	Evidence string           `json:"evidence"`
}

type ResolverReport struct {
	Owner         ResolvMode `json:"owner"`
	SymlinkTarget string     `json:"symlink_target,omitempty"`
	WSLGenerated  Capability `json:"wsl_generated"`
	DNSTunneling  Capability `json:"dns_tunneling"`
}

func detectSystemd(fsys fs.FS) (string, Capability) {
	pid1 := strings.TrimSpace(readText(fsys, "proc/1/comm"))
	switch pid1 {
	case "":
		return "unknown", Capability{CapabilityUnknown, "could not read /proc/1/comm"}
	case "systemd":
		return pid1, Capability{CapabilityAvailable, "/proc/1/comm reports systemd as PID 1"}
	default:
		return pid1, Capability{CapabilityUnavailable, "/proc/1/comm reports a different init process"}
	}
}

// Environment lookup is optional so existing ExecProbe implementations remain
// usable and fixtures never accidentally read the test runner's session bus.
func probeEnv(probe ExecProbe, name string) string {
	if env, ok := probe.(interface{ Getenv(string) string }); ok {
		return env.Getenv(name)
	}
	return ""
}

func detectSessionServices(fsys fs.FS, probe ExecProbe) (Capability, Capability) {
	unknownSecret := Capability{CapabilityUnknown, "a reachable session D-Bus is needed to check Secret Service"}
	address := probeEnv(probe, "DBUS_SESSION_BUS_ADDRESS")
	if address == "" {
		runtimeDir := probeEnv(probe, "XDG_RUNTIME_DIR")
		if strings.HasPrefix(runtimeDir, "/") && exists(fsys, strings.TrimPrefix(path.Join(runtimeDir, "bus"), "/")) {
			address = "unix:path=" + path.Join(runtimeDir, "bus")
		}
	}
	if address == "" {
		return Capability{CapabilityUnavailable, "no explicit session bus address or XDG runtime bus socket was observed"}, unknownSecret
	}
	// Do not use autolaunch addresses, remote buses, or address alternatives.
	if !strings.HasPrefix(address, "unix:") || strings.Contains(address, ";") {
		return Capability{CapabilityUnknown, "session bus address is not a single explicit local Unix address; no connection attempted"}, unknownSecret
	}
	if _, err := probe.LookPath("busctl"); err != nil {
		return Capability{CapabilityUnknown, "busctl is unavailable; session bus address was not verified"}, unknownSecret
	}
	// Query the bus daemon, never activate or call the keyring service itself.
	out, err := probe.Output("busctl", "--address="+address, "--no-pager", "--auto-start=no", "--timeout=1s",
		"call", "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner", "s", "org.freedesktop.secrets")
	if err != nil {
		return Capability{CapabilityUnknown, "session bus query failed or timed out"}, unknownSecret
	}
	switch strings.TrimSpace(string(out)) {
	case "b true":
		return Capability{CapabilityAvailable, "session bus answered NameHasOwner"},
			Capability{CapabilityAvailable, "org.freedesktop.secrets has a session bus owner; collection access and unlock were not tested"}
	case "b false":
		return Capability{CapabilityAvailable, "session bus answered NameHasOwner"},
			Capability{CapabilityUnavailable, "org.freedesktop.secrets has no session bus owner; service activation was not attempted"}
	default:
		return Capability{CapabilityUnknown, "session bus query returned an unrecognized result"}, unknownSecret
	}
}

func detectInterop(fsys fs.FS, probe ExecProbe, kind EnvKind) Capability {
	if kind != EnvWSL2 && kind != EnvWSL1 {
		return Capability{CapabilityNotApplicable, "Windows interop is a WSL capability"}
	}
	globalStatus := strings.TrimSpace(readText(fsys, "proc/sys/fs/binfmt_misc/status"))
	registration := readText(fsys, "proc/sys/fs/binfmt_misc/WSLInterop")
	lines := strings.Split(strings.TrimSpace(registration), "\n")
	if globalStatus == "disabled" || lines[0] == "disabled" {
		return Capability{CapabilityUnavailable, "the WSL interop executable handler is disabled"}
	}
	if lines[0] != "enabled" {
		return Capability{CapabilityUnknown, "an enabled WSLInterop executable handler was not observed"}
	}
	socket := probeEnv(probe, "WSL_INTEROP")
	if !strings.HasPrefix(socket, "/") {
		return Capability{CapabilityUnknown, "WSLInterop handler is enabled but no absolute WSL_INTEROP session socket was provided"}
	}
	info, err := fs.Stat(fsys, strings.TrimPrefix(socket, "/"))
	if err != nil || info.Mode()&fs.ModeSocket == 0 {
		return Capability{CapabilityUnknown, "WSLInterop handler is enabled but the WSL_INTEROP session socket was not observed"}
	}
	return Capability{CapabilityAvailable, "enabled WSLInterop handler and session socket observed; Windows process execution was not tested"}
}

func detectResolver(fsys fs.FS, kind EnvKind) ResolverReport {
	report := ResolverReport{
		Owner:        ResolvUnknown,
		WSLGenerated: Capability{CapabilityNotApplicable, "WSL resolver generation is a WSL capability"},
		DNSTunneling: Capability{CapabilityNotApplicable, "Windows DNS tunneling is a WSL2 capability"},
	}
	isWSL := kind == EnvWSL2 || kind == EnvWSL1
	if isWSL {
		report.WSLGenerated = Capability{CapabilityUnknown, "could not read /etc/resolv.conf"}
	}
	if kind == EnvWSL2 {
		report.DNSTunneling = Capability{CapabilityUnknown, "effective Windows DNS tunneling is not observable from resolver ownership alone; check the host configuration"}
	}
	report.SymlinkTarget, _ = fs.ReadLink(fsys, "etc/resolv.conf")
	data, err := fs.ReadFile(fsys, "etc/resolv.conf")
	if err != nil {
		return report
	}
	lower := strings.ToLower(string(data))
	generated := strings.Contains(lower, "automatically generated by wsl")
	if isWSL {
		if generated {
			report.WSLGenerated = Capability{CapabilityAvailable, "/etc/resolv.conf contains the WSL generation header"}
		} else {
			report.WSLGenerated = Capability{CapabilityUnknown, "/etc/resolv.conf has no WSL generation header; generation settings were not inferred"}
		}
	}

	target := report.SymlinkTarget
	if target != "" {
		if strings.HasPrefix(target, "/") {
			target = path.Clean(target)
		} else {
			target = path.Join("/etc", target)
		}
	}
	switch {
	case strings.HasPrefix(target, "/run/systemd/resolve/") || strings.Contains(lower, "systemd-resolved"):
		report.Owner = ResolvSystemd
	case target == "/run/resolvconf/resolv.conf" || strings.Contains(lower, "generated by resolvconf"):
		report.Owner = ResolvResolvconf
	case strings.HasPrefix(target, "/run/NetworkManager/") || strings.Contains(lower, "generated by networkmanager"):
		report.Owner = ResolvNetworkManager
	case isWSL && generated:
		report.Owner = ResolvWSLGenerated
	case target == "":
		report.Owner = ResolvPlainFile
	}
	if kind == EnvWSL2 && hasNameserver(string(data), "10.255.255.254") {
		report.DNSTunneling = Capability{CapabilityUnknown, "/etc/resolv.conf uses the default WSL DNS tunneling address 10.255.255.254; an address alone does not prove active tunneling"}
	}
	return report
}

func hasNameserver(data, address string) bool {
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" && fields[1] == address {
			return true
		}
	}
	return false
}
