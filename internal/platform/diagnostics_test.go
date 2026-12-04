package platform

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

type diagnosticProbe struct {
	fakeExec
	env   map[string]string
	calls [][]string
}

func (p *diagnosticProbe) Getenv(name string) string { return p.env[name] }
func (p *diagnosticProbe) Output(name string, args ...string) ([]byte, error) {
	p.calls = append(p.calls, append([]string{name}, args...))
	return p.fakeExec.Output(name, args...)
}

// MapFS supplies followed file contents; this wrapper also supplies link targets.
type resolverFS struct {
	fstest.MapFS
	links map[string]string
}

func (f resolverFS) ReadLink(name string) (string, error) {
	if target, ok := f.links[name]; ok {
		return target, nil
	}
	return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrInvalid}
}

func (f resolverFS) Lstat(name string) (fs.FileInfo, error) { return f.MapFS.Stat(name) }

func TestSystemdIsPID1(t *testing.T) {
	for _, tt := range []struct {
		name   string
		pid1   string
		status CapabilityStatus
	}{
		{"enabled", "systemd\n", CapabilityAvailable},
		{"disabled with stale systemd directory", "init\n", CapabilityUnavailable},
		{"unreadable PID1", "", CapabilityUnknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := fstest.MapFS{
				"proc/sys/kernel/osrelease": {Data: []byte("6.6.87.2-microsoft-standard-WSL2\n")},
				"run/systemd/system":        {Mode: fs.ModeDir},
			}
			if tt.pid1 != "" {
				root["proc/1/comm"] = &fstest.MapFile{Data: []byte(tt.pid1)}
			}
			env, err := Detect(root, fakeExec{})
			if err != nil {
				t.Fatal(err)
			}
			if env.Systemd.Status != tt.status || env.HasSystemd != (tt.status == CapabilityAvailable) {
				t.Fatalf("systemd status = %+v, HasSystemd = %v", env.Systemd, env.HasSystemd)
			}
			if env.PID1 == "" {
				t.Fatal("PID1 must be explicit even when unknown")
			}
		})
	}
}

func TestSessionDBusAndSecretServiceAreSeparate(t *testing.T) {
	for _, tt := range []struct {
		name       string
		env        map[string]string
		tools      fakeExec
		dbus       CapabilityStatus
		secret     CapabilityStatus
		wantProbes int
	}{
		{
			name: "no session bus", dbus: CapabilityUnavailable, secret: CapabilityUnknown,
		},
		{
			name: "bus address without tools", env: map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus"},
			dbus: CapabilityUnknown, secret: CapabilityUnknown,
		},
		{
			name: "bus with no keyring", env: map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus"},
			tools: fakeExec{"busctl": {out: "b false\n"}}, dbus: CapabilityAvailable, secret: CapabilityUnavailable, wantProbes: 1,
		},
		{
			name: "existing keyring service", env: map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus"},
			tools: fakeExec{"busctl": {out: "b true\n"}}, dbus: CapabilityAvailable, secret: CapabilityAvailable, wantProbes: 1,
		},
		{
			name: "runtime bus without address variable", env: map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000"},
			tools: fakeExec{"busctl": {out: "b false\n"}}, dbus: CapabilityAvailable, secret: CapabilityUnavailable, wantProbes: 1,
		},
		{
			name: "unreachable or timed out bus", env: map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/missing/bus"},
			tools: fakeExec{"busctl": {err: context.DeadlineExceeded}}, dbus: CapabilityUnknown, secret: CapabilityUnknown, wantProbes: 1,
		},
		{
			name: "unexpected bus output", env: map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus"},
			tools: fakeExec{"busctl": {out: "unexpected\n"}}, dbus: CapabilityUnknown, secret: CapabilityUnknown, wantProbes: 1,
		},
		{
			name: "autolaunch rejected", env: map[string]string{"DBUS_SESSION_BUS_ADDRESS": "autolaunch:"},
			tools: fakeExec{"busctl": {out: "b true\n"}}, dbus: CapabilityUnknown, secret: CapabilityUnknown,
		},
		{
			name: "autolaunch fallback rejected", env: map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus;autolaunch:"},
			tools: fakeExec{"busctl": {out: "b true\n"}}, dbus: CapabilityUnknown, secret: CapabilityUnknown,
		},
		{
			name: "remote bus rejected", env: map[string]string{"DBUS_SESSION_BUS_ADDRESS": "tcp:host=example.invalid,port=1234"},
			tools: fakeExec{"busctl": {out: "b true\n"}}, dbus: CapabilityUnknown, secret: CapabilityUnknown,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := fstest.MapFS{"run/user/1000/bus": {Mode: fs.ModeSocket}}
			probe := &diagnosticProbe{fakeExec: tt.tools, env: tt.env}
			dbus, secret := detectSessionServices(root, probe)
			if dbus.Status != tt.dbus || secret.Status != tt.secret {
				t.Fatalf("session D-Bus = %+v, Secret Service = %+v", dbus, secret)
			}
			if len(probe.calls) != tt.wantProbes {
				t.Fatalf("subprocess calls = %v, want %d", probe.calls, tt.wantProbes)
			}
			if tt.wantProbes != 0 {
				want := []string{"busctl", "--address=" + tt.env["DBUS_SESSION_BUS_ADDRESS"], "--no-pager", "--auto-start=no", "--timeout=1s",
					"call", "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner", "s", "org.freedesktop.secrets"}
				if tt.env["DBUS_SESSION_BUS_ADDRESS"] == "" {
					want[1] = "--address=unix:path=/run/user/1000/bus"
				}
				if !reflect.DeepEqual(probe.calls[0], want) {
					t.Fatalf("bus probe = %q, want non-activating owner lookup %q", probe.calls[0], want)
				}
			}
		})
	}
}

func TestSessionServicesDoNotDependOnSystemd(t *testing.T) {
	for _, pid1 := range []string{"init", "systemd"} {
		t.Run(pid1, func(t *testing.T) {
			root := fstest.MapFS{"proc/1/comm": {Data: []byte(pid1)}}
			probe := &diagnosticProbe{
				fakeExec: fakeExec{"busctl": {out: "b true\n"}},
				env:      map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus"},
			}
			env, err := Detect(root, probe)
			if err != nil {
				t.Fatal(err)
			}
			if env.SessionDBus.Status != CapabilityAvailable || env.SecretService.Status != CapabilityAvailable {
				t.Fatalf("PID1 %s must not determine session service availability: %+v", pid1, env)
			}
		})
	}
}

func TestProbeFixturesDoNotReadProcessEnvironment(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/unexpected/session")
	dbus, secret := detectSessionServices(fstest.MapFS{}, fakeExec{"busctl": {out: "b true\n"}})
	if dbus.Status != CapabilityUnavailable || secret.Status != CapabilityUnknown {
		t.Fatalf("fixture used process environment: %+v, %+v", dbus, secret)
	}
}

func TestWindowsInterop(t *testing.T) {
	for _, tt := range []struct {
		name         string
		kind         EnvKind
		globalStatus string
		registration string
		socket       string
		socketMode   fs.FileMode
		want         CapabilityStatus
	}{
		{name: "native", kind: EnvLinux, want: CapabilityNotApplicable},
		{name: "missing handler", kind: EnvWSL2, want: CapabilityUnknown},
		{name: "disabled handler", kind: EnvWSL2, registration: "disabled\n", want: CapabilityUnavailable},
		{name: "disabled binfmt", kind: EnvWSL2, globalStatus: "disabled\n", registration: "enabled\n", want: CapabilityUnavailable},
		{name: "missing session", kind: EnvWSL2, registration: "enabled\ninterpreter /init\n", want: CapabilityUnknown},
		{name: "stale session", kind: EnvWSL2, registration: "enabled\n", socket: "/run/WSL/stale_interop", want: CapabilityUnknown},
		{name: "session file is not a socket", kind: EnvWSL2, registration: "enabled\n", socket: "/run/WSL/123_interop", want: CapabilityUnknown},
		{name: "configured session", kind: EnvWSL2, registration: "enabled\ninterpreter /init\n", socket: "/run/WSL/123_interop", socketMode: fs.ModeSocket, want: CapabilityAvailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := fstest.MapFS{}
			if tt.globalStatus != "" {
				root["proc/sys/fs/binfmt_misc/status"] = &fstest.MapFile{Data: []byte(tt.globalStatus)}
			}
			if tt.registration != "" {
				root["proc/sys/fs/binfmt_misc/WSLInterop"] = &fstest.MapFile{Data: []byte(tt.registration)}
			}
			if tt.socket == "/run/WSL/123_interop" {
				root["run/WSL/123_interop"] = &fstest.MapFile{Mode: tt.socketMode}
			}
			probe := &diagnosticProbe{env: map[string]string{"WSL_INTEROP": tt.socket}}
			got := detectInterop(root, probe, tt.kind)
			if got.Status != tt.want {
				t.Fatalf("interop = %+v, want %s", got, tt.want)
			}
			if len(probe.calls) != 0 {
				t.Fatal("interop diagnostics must not start Windows processes")
			}
		})
	}
}

func TestResolverOwnership(t *testing.T) {
	for _, tt := range []struct {
		name      string
		kind      EnvKind
		content   string
		target    string
		owner     ResolvMode
		generated CapabilityStatus
		tunneling CapabilityStatus
	}{
		{"WSL generated NAT resolver", EnvWSL2, "# This file was automatically generated by WSL\nnameserver 172.20.0.1\n", "", ResolvWSLGenerated, CapabilityAvailable, CapabilityUnknown},
		{"WSL DNS tunneling address is only evidence", EnvWSL2, "# This file was automatically generated by WSL\nnameserver 10.255.255.254\n", "", ResolvWSLGenerated, CapabilityAvailable, CapabilityUnknown},
		{"custom resolver", EnvWSL2, "nameserver 1.1.1.1\n", "", ResolvPlainFile, CapabilityUnknown, CapabilityUnknown},
		{"resolved relative link", EnvWSL2, "nameserver 127.0.0.53\n", "../run/systemd/resolve/stub-resolv.conf", ResolvSystemd, CapabilityUnknown, CapabilityUnknown},
		{"resolved absolute link", EnvWSL2, "nameserver 172.20.0.1\n", "/run/systemd/resolve/resolv.conf", ResolvSystemd, CapabilityUnknown, CapabilityUnknown},
		{"resolved header", EnvWSL2, "# This is managed by systemd-resolved\nnameserver 127.0.0.53\n", "", ResolvSystemd, CapabilityUnknown, CapabilityUnknown},
		{"loopback alone is not ownership", EnvWSL2, "nameserver 127.0.0.53\n", "", ResolvPlainFile, CapabilityUnknown, CapabilityUnknown},
		{"resolvconf link", EnvWSL2, "nameserver 1.1.1.1\n", "/run/resolvconf/resolv.conf", ResolvResolvconf, CapabilityUnknown, CapabilityUnknown},
		{"resolvconf header", EnvWSL2, "# Dynamic resolv.conf file generated by resolvconf\nnameserver 1.1.1.1\n", "", ResolvResolvconf, CapabilityUnknown, CapabilityUnknown},
		{"NetworkManager link", EnvLinux, "nameserver 1.1.1.1\n", "/run/NetworkManager/resolv.conf", ResolvNetworkManager, CapabilityNotApplicable, CapabilityNotApplicable},
		{"NetworkManager header", EnvWSL2, "# Generated by NetworkManager\nnameserver 1.1.1.1\n", "", ResolvNetworkManager, CapabilityUnknown, CapabilityUnknown},
		{"unknown link owner", EnvWSL2, "nameserver 1.1.1.1\n", "/run/custom/resolv.conf", ResolvUnknown, CapabilityUnknown, CapabilityUnknown},
		{"native plain", EnvLinux, "nameserver 1.1.1.1\n", "", ResolvPlainFile, CapabilityNotApplicable, CapabilityNotApplicable},
		{"WSL1 generated", EnvWSL1, "# This file was automatically generated by WSL\nnameserver 172.20.0.1\n", "", ResolvWSLGenerated, CapabilityAvailable, CapabilityNotApplicable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := resolverFS{
				MapFS: fstest.MapFS{"etc/resolv.conf": {Data: []byte(tt.content)}},
				links: map[string]string{"etc/resolv.conf": tt.target},
			}
			got := detectResolver(root, tt.kind)
			if got.Owner != tt.owner || got.WSLGenerated.Status != tt.generated || got.DNSTunneling.Status != tt.tunneling {
				t.Fatalf("resolver = %+v", got)
			}
			if got.SymlinkTarget != tt.target {
				t.Fatalf("link target = %q, want %q", got.SymlinkTarget, tt.target)
			}
			if strings.Contains(tt.content, "10.255.255.254") && !strings.Contains(got.DNSTunneling.Evidence, "10.255.255.254") {
				t.Fatal("tunneling evidence omitted the observed address")
			}
		})
	}
}

func TestResolverReadsRealSymlink(t *testing.T) {
	root := t.TempDir()
	for _, directory := range []string{"etc", "run/systemd/resolve"} {
		if err := os.MkdirAll(filepath.Join(root, directory), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "run/systemd/resolve/stub-resolv.conf"), []byte("nameserver 127.0.0.53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../run/systemd/resolve/stub-resolv.conf", filepath.Join(root, "etc/resolv.conf")); err != nil {
		t.Fatal(err)
	}
	got := detectResolver(os.DirFS(root), EnvWSL2)
	if got.Owner != ResolvSystemd || got.SymlinkTarget != "../run/systemd/resolve/stub-resolv.conf" {
		t.Fatalf("real resolver symlink = %+v", got)
	}
}

func TestUnreadableResolverIsUnknown(t *testing.T) {
	got := detectResolver(fstest.MapFS{}, EnvWSL2)
	if got.Owner != ResolvUnknown || got.WSLGenerated.Status != CapabilityUnknown || got.DNSTunneling.Status != CapabilityUnknown {
		t.Fatalf("missing resolver = %+v", got)
	}
}

func TestNetworkingModeNeedsEvidence(t *testing.T) {
	for _, tt := range []struct {
		name  string
		tools fakeExec
		want  string
	}{
		{"missing wslinfo", fakeExec{}, "unknown"},
		{"failed wslinfo", fakeExec{"wslinfo": {err: errors.New("failed")}}, "unknown"},
		{"timed out wslinfo", fakeExec{"wslinfo": {err: context.DeadlineExceeded}}, "unknown"},
		{"empty wslinfo output", fakeExec{"wslinfo": {}}, "unknown"},
		{"unrecognized output", fakeExec{"wslinfo": {out: "default"}}, "unknown"},
		{"NAT", fakeExec{"wslinfo": {out: "NAT\n"}}, "nat"},
		{"mirrored", fakeExec{"wslinfo": {out: "mirrored\n"}}, "mirrored"},
		{"virtio proxy", fakeExec{"wslinfo": {out: "virtioproxy\n"}}, "virtioproxy"},
		{"none", fakeExec{"wslinfo": {out: "none\n"}}, "none"},
		{"standard WSL utility path", fakeExec{"/usr/lib/wsl/wslinfo": {out: "mirrored\n"}}, "mirrored"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, evidence := wslNetMode(tt.tools)
			if got != tt.want || evidence == "" {
				t.Fatalf("mode = %q, evidence = %q, want %q", got, evidence, tt.want)
			}
		})
	}
}

func TestWSL1RejectedAndOlderWSL2Recognized(t *testing.T) {
	for _, tt := range []struct {
		release string
		kind    EnvKind
	}{
		{"4.4.0-19041-Microsoft", EnvWSL1},
		{"4.4.0-19041-microsoft", EnvWSL1},
		{"4.19.104-microsoft-standard", EnvWSL2},
		{"6.6.87.2-microsoft-standard-WSL2", EnvWSL2},
	} {
		t.Run(tt.release, func(t *testing.T) {
			root := fstest.MapFS{
				"proc/sys/kernel/osrelease": {Data: []byte(tt.release)},
				"sys/module/wireguard":      {Mode: fs.ModeDir},
				"dev/net/tun":               {},
			}
			env, err := Detect(root, fakeExec{})
			if err != nil || env.Kind != tt.kind {
				t.Fatalf("Detect = %+v, %v", env, err)
			}
			err = UnsupportedError(env)
			if tt.kind == EnvWSL1 {
				if err == nil || env.WGBackend != BackendUnsupported || env.DNSStrategy != DNSUnsupported {
					t.Fatalf("WSL1 was not rejected: %+v, %v", env, err)
				}
			} else if err != nil || env.WSLNetMode != "unknown" {
				t.Fatalf("WSL2 with missing tools = %+v, %v", env, err)
			}
		})
	}
}

func TestRuntimeReportIncludesDiagnosticsAndLimits(t *testing.T) {
	env, err := Detect(fstest.MapFS{
		"proc/sys/kernel/osrelease": {Data: []byte("6.6.87.2-microsoft-standard-WSL2")},
		"proc/1/comm":               {Data: []byte("init\n")},
	}, fakeExec{})
	if err != nil {
		t.Fatal(err)
	}
	report := RuntimeReport(env, "/usr/bin/pvpn")
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	observedEnv := decoded["env"].(map[string]any)
	for _, key := range []string{"pid1", "systemd", "session_dbus", "secret_service", "windows_interop", "resolver", "wsl_net_mode_evidence"} {
		if _, ok := observedEnv[key]; !ok {
			t.Errorf("runtime JSON omitted %s", key)
		}
	}
	if report["binary"] != "/usr/bin/pvpn" || report["go_version"] == "" {
		t.Fatal("legacy report metadata was lost")
	}
	if _, ok := report["security_scope"]; !ok {
		t.Fatal("WSL report omitted its security boundary")
	}
	if _, ok := report["wsl_host_checks"]; !ok {
		t.Fatal("WSL report omitted host checks for unknown mode and DNS tunneling")
	}
	if _, ok := report["diagnostic_notes"]; !ok {
		t.Fatal("report omitted capability limits")
	}
	if _, ok := RuntimeReport(Env{Kind: EnvLinux}, "pvpn")["wsl_host_checks"]; ok {
		t.Fatal("native Linux report includes inapplicable host checks")
	}
}

func TestOSExecProbeTimeout(t *testing.T) {
	for _, timeout := range []time.Duration{0, 25 * time.Millisecond} {
		_, err := (OSExecProbe{Timeout: timeout}).Output(os.Args[0], "-test.run=^TestExecProbeHelper$", "--", "block")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("probe timeout %s returned %v, want deadline exceeded", timeout, err)
		}
	}
}

func TestOSExecProbeHasNoTerminalInput(t *testing.T) {
	out, err := (OSExecProbe{Timeout: 3 * time.Second}).Output(os.Args[0], "-test.run=^TestExecProbeHelper$", "--", "stdin")
	if err != nil || string(out) != "closed" {
		t.Fatalf("probe stdin result = %q, %v", out, err)
	}
}

func TestExecProbeHelper(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "--" {
		return
	}
	switch os.Args[len(os.Args)-1] {
	case "block":
		time.Sleep(10 * time.Second)
		os.Exit(1)
	case "stdin":
		data, err := io.ReadAll(os.Stdin)
		if err != nil || len(data) != 0 {
			os.Exit(1)
		}
		_, _ = os.Stdout.WriteString("closed")
		os.Exit(0)
	}
}
