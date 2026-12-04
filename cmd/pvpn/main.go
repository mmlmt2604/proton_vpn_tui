package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing/fstest"
	"time"

	tea "charm.land/bubbletea/v2"
	"golang.org/x/term"

	"proton_vpn_tui/internal/api"
	"proton_vpn_tui/internal/diag"
	"proton_vpn_tui/internal/helper"
	"proton_vpn_tui/internal/platform"
	"proton_vpn_tui/internal/profile"
	"proton_vpn_tui/internal/store"
	"proton_vpn_tui/internal/tui"
	"proton_vpn_tui/internal/vpn"
)

func profileStoreDir() string {
	return filepath.Join(store.DefaultDir(), "profiles")
}

func newBrowserOpener(env platform.Env, run func(string, ...string) error) func(context.Context, string) error {
	return func(_ context.Context, url string) error {
		return platform.OpenBrowser(env, url, run)
	}
}

func main() {
	os.Exit(run(os.Args, os.Stdout))
}

func run(args []string, out io.Writer) int {
	if len(args) < 2 {
		fmt.Fprintln(out, "usage: pvpn <tui|login|servers|genconf|connect|disconnect|status|doctor|helper|protection|storage>")
		return 2
	}
	switch args[1] {
	case "tui":
		return runTui(args[2:], out)
	case "doctor":
		return runDoctor(args[2:], out)
	case "login":
		return runLogin(args[2:], out)
	case "servers":
		return runServers(args[2:], out)
	case "genconf":
		return runGenconf(args[2:], out)
	case "connect":
		return runConnect(args[2:], out)
	case "disconnect":
		return runDisconnect(args[2:], out)
	case "status":
		return runStatus(args[2:], out)
	case "helper":
		return runHelper(args[2:], out)
	case "protection":
		return runProtection(args[2:], out)
	case "storage":
		return runStorage(args[2:], out)
	default:
		fmt.Fprintf(out, "unknown command %q\n", args[1])
		return 2
	}
}

func authedClient(baseURL string, st store.Store) (*api.Client, error) {
	sess, err := st.LoadSession()
	if err != nil {
		return nil, err
	}
	return api.NewClient(baseURL, sess, st.SaveSession), nil
}

func loadVPNAccount(ctx context.Context, client *api.Client) (api.VPNAccount, error) {
	acct, err := client.VPNAccount(ctx)
	if err != nil {
		return api.VPNAccount{}, fmt.Errorf("load VPN account: %w", err)
	}
	return acct, nil
}

type bootstrapHelper interface {
	Close() error
}

type helperPreflightOps struct {
	Dial   func(context.Context) (bootstrapHelper, error)
	Ensure func(context.Context) (bootstrapHelper, error)
}

const helperPermissionMessage = "VPN setup requires administrator permission to configure WireGuard, routes, and DNS."

func ensureTUIHelper(ctx context.Context, out io.Writer, ops helperPreflightOps) error {
	h, err := ops.Dial(ctx)
	if err != nil {
		fmt.Fprintln(out, helperPermissionMessage)
		h, err = ops.Ensure(ctx)
		if err != nil {
			return fmt.Errorf("start privileged helper: %w", err)
		}
	}
	if err := h.Close(); err != nil {
		return fmt.Errorf("verify privileged helper: %w", err)
	}
	return nil
}

type tuiRuntime struct {
	Detect    func() (platform.Env, error)
	Preflight func(context.Context, io.Writer) error
	Run       func(tui.Deps) error
}

const tuiExitCleanupTimeout = 5 * time.Second

// runTUIProgram restores the terminal before attempting tunnel cleanup. The
// cleanup is also bounded because it is best effort during process exit; a
// wedged privileged helper must never hold the user's terminal hostage.
func runTUIProgram(deps tui.Deps) error {
	operationCtx, cancelOperations := context.WithCancel(context.Background())
	deps.OperationContext = operationCtx
	model, err := tea.NewProgram(tui.NewApp(deps)).Run()
	// Bubble Tea has restored the terminal at this point. Stop any selection
	// command still running before reconciling the final tunnel state.
	cancelOperations()
	app, ok := model.(tui.App)
	if ok {
		cleanupTUIOnExit(app, tuiExitCleanupTimeout)
	}
	return err
}

type tuiExitModel interface {
	NeedsDisconnectOnExit() bool
	DisconnectOnExit(context.Context) error
}

func cleanupTUIOnExit(app tuiExitModel, timeout time.Duration) {
	if !app.NeedsDisconnectOnExit() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = app.DisconnectOnExit(ctx)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func productionTUIRuntime() tuiRuntime {
	return tuiRuntime{
		Detect: func() (platform.Env, error) {
			return platform.Detect(platform.RootFS(), platform.OSExecProbe{})
		},
		Preflight: func(ctx context.Context, out io.Writer) error {
			return ensureTUIHelper(ctx, out, helperPreflightOps{
				Dial: func(ctx context.Context) (bootstrapHelper, error) {
					return helper.Dial(ctx)
				},
				Ensure: func(ctx context.Context) (bootstrapHelper, error) {
					return helper.Ensure(ctx)
				},
			})
		},
		Run: runTUIProgram,
	}
}

func runTui(args []string, out io.Writer) int {
	return runTuiWithRuntime(args, out, productionTUIRuntime())
}

func runTuiWithRuntime(args []string, out io.Writer, runtime tuiRuntime) int {
	fsFlag := flag.NewFlagSet("tui", flag.ContinueOnError)
	fsFlag.SetOutput(io.Discard)
	baseURL := fsFlag.String("base-url", api.DefaultBaseURL, "Proton API base URL")
	if err := fsFlag.Parse(args); err != nil {
		fmt.Fprintln(out, err)
		return 2
	}
	env, err := runtime.Detect()
	if err == nil {
		err = platform.UnsupportedError(env)
	}
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	if err := runtime.Preflight(context.Background(), out); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	st := store.Open()
	profiles := profile.NewStore(profileStoreDir())
	backend := store.BackendInfo(st)
	storageLabel := backend.Backend
	if backend.Plaintext {
		storageLabel += " (plaintext files)"
	} else if backend.LegacyFiles {
		storageLabel += " (legacy plaintext remains; use pvpn storage migrate)"
	}
	deps := tui.Deps{CredentialBackend: storageLabel}
	var client *api.Client
	if sess, err := st.LoadSession(); err == nil && sess.AccessToken != "" {
		client = api.NewClient(*baseURL, sess, st.SaveSession)
		deps.StartLoggedIn = true
		deps.Username = sess.Username
	} else {
		client = api.NewClient(*baseURL, nil, st.SaveSession)
	}
	deps.Login = func(ctx context.Context, username, password string) (api.LoginResult, error) {
		if err := store.Check(st); err != nil {
			return api.LoginResult{}, fmt.Errorf("credential storage: %w", err)
		}
		res, err := client.Login(ctx, username, password)
		if err == nil {
			err = st.SaveSession(res.Session)
		}
		return res, err
	}
	deps.SubmitTOTP = client.SubmitTOTP
	deps.LoadUser = client.User
	deps.LoadServers = func(ctx context.Context) ([]api.LogicalServer, api.VPNAccount, error) {
		acct, err := loadVPNAccount(ctx, client)
		if err != nil {
			return nil, api.VPNAccount{}, err
		}
		servers, err := client.Logicals(ctx)
		return servers, acct, err
	}
	deps.LoadProfiles = func(context.Context) ([]profile.Profile, error) {
		return profiles.List()
	}
	deps.PreviewProfile = func(_ context.Context, path string) (profile.Profile, error) {
		return profile.Preview(path)
	}
	deps.SaveProfile = func(_ context.Context, imported profile.Profile) (profile.Profile, error) {
		return profiles.Save(imported)
	}
	bringUp := func(ctx context.Context, cfg vpn.WireGuardConfig) (vpn.ConnectionStatus, error) {
		h, err := helper.Dial(ctx)
		if err != nil {
			return vpn.ConnectionStatus{}, err
		}
		return bringUpOwnedTunnel(ctx, cfg, h)
	}
	deps.Connect, deps.ConnectProfile = newConnectors(
		func(ctx context.Context, target string) (vpn.WireGuardConfig, error) {
			return buildConnectConfig(ctx, st, client, target)
		},
		bringUp,
	)
	deps.OpenBrowser = newBrowserOpener(env, func(name string, args ...string) error {
		return exec.Command(name, args...).Start()
	})
	deps.Disconnect = func(ctx context.Context) error {
		h, err := helper.Dial(ctx)
		if err != nil {
			return err
		}
		return disconnectOwnedTunnel(ctx, h)
	}
	deps.Status = func(ctx context.Context) (vpn.ConnectionStatus, error) {
		h, err := helper.Dial(ctx)
		if err != nil {
			return vpn.ConnectionStatus{}, err
		}
		return statusOwnedTunnel(ctx, h)
	}
	deps.Latency = func(ctx context.Context) (time.Duration, error) {
		return diag.Latency(ctx, diag.DefaultProbeAddr)
	}
	deps.CheckLeaks = func(ctx context.Context) (diag.LeakReport, error) {
		return diag.NewChecker("pvpn0").Check()
	}
	// Ask Proton's own API for the caller's public IP rather than a third-party
	// echo service, so the check adds no extra parties to trust.
	deps.PublicIP = client.Location
	if err := runtime.Run(deps); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	return 0
}

func runServers(args []string, out io.Writer) int {
	fsFlag := flag.NewFlagSet("servers", flag.ContinueOnError)
	fsFlag.SetOutput(io.Discard)
	baseURL := fsFlag.String("base-url", api.DefaultBaseURL, "Proton API base URL")
	country := fsFlag.String("country", "", "exit country")
	p2p := fsFlag.Bool("p2p", false, "P2P only")
	if err := fsFlag.Parse(args); err != nil {
		fmt.Fprintln(out, err)
		return 2
	}
	client, err := authedClient(*baseURL, store.Open())
	if err != nil {
		fmt.Fprintln(out, "load stored session:", err)
		return 1
	}
	acct, err := loadVPNAccount(context.Background(), client)
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	all, err := client.Logicals(context.Background())
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	filter := api.Filter{Country: *country, MaxTier: acct.MaxTier, OnlineOnly: true}
	if *p2p {
		filter.Feature = api.FeatureP2P
	}
	for _, s := range api.FilterServers(all, filter) {
		fmt.Fprintf(out, "%s %s %s load=%d tier=%d\n", s.Name, s.ExitCountry, s.City, s.Load, s.Tier)
	}
	return 0
}

func runGenconf(args []string, out io.Writer) int {
	fsFlag := flag.NewFlagSet("genconf", flag.ContinueOnError)
	fsFlag.SetOutput(io.Discard)
	baseURL := fsFlag.String("base-url", api.DefaultBaseURL, "Proton API base URL")
	if err := fsFlag.Parse(args); err != nil {
		fmt.Fprintln(out, err)
		return 2
	}
	if fsFlag.NArg() != 1 {
		fmt.Fprintln(out, "usage: pvpn genconf <server-name>")
		return 2
	}
	st := store.Open()
	client, err := authedClient(*baseURL, st)
	if err != nil {
		fmt.Fprintln(out, "load stored session:", err)
		return 1
	}
	kp, err := loadKeyPair(st)
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	_, _ = client.RegisterKey(context.Background(), kp)
	all, err := client.Logicals(context.Background())
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	for _, s := range all {
		if s.Name == fsFlag.Arg(0) {
			cfg, err := vpn.BuildConfig(kp, s, api.PhysicalServer{}, vpn.Options{})
			if err != nil {
				fmt.Fprintln(out, err)
				return 1
			}
			fmt.Fprint(out, cfg.RenderQuick())
			return 0
		}
	}
	fmt.Fprintln(out, "server not found")
	return 1
}

func runLogin(args []string, out io.Writer) int {
	fsFlag := flag.NewFlagSet("login", flag.ContinueOnError)
	fsFlag.SetOutput(io.Discard)
	baseURL := fsFlag.String("base-url", api.DefaultBaseURL, "Proton API base URL")
	if err := fsFlag.Parse(args); err != nil {
		fmt.Fprintln(out, err)
		return 2
	}
	st := store.Open()
	if err := store.Check(st); err != nil {
		fmt.Fprintln(out, "credential storage:", err)
		fmt.Fprintln(out, "Use a Secret Service keyring, or explicitly select plaintext files with PVPN_SECRET_STORE=file.")
		return 1
	}
	if sess, err := st.LoadSession(); err == nil && sess.AccessToken != "" {
		fmt.Fprintf(out, "already logged in as %s\n", sess.UID)
		return 0
	}
	in := bufio.NewReader(os.Stdin)
	fmt.Fprint(out, "Username: ")
	username, _ := in.ReadString('\n')
	username = strings.TrimSpace(username)
	fmt.Fprint(out, "Password: ")
	passBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(out)
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	client := api.NewClient(*baseURL, nil, st.SaveSession)
	res, err := client.Login(context.Background(), username, string(passBytes))
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	if res.NeedTwoFactor {
		fmt.Fprint(out, "TOTP: ")
		code, _ := in.ReadString('\n')
		if err := client.SubmitTOTP(context.Background(), strings.TrimSpace(code)); err != nil {
			fmt.Fprintln(out, err)
			return 1
		}
	}
	if err := st.SaveSession(res.Session); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	fmt.Fprintf(out, "logged in as %s\n", res.Session.UID)
	return 0
}

func runDoctor(args []string, out io.Writer) int {
	fsFlag := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fsFlag.SetOutput(io.Discard)
	testWSL1 := fsFlag.Bool("test-wsl1", false, "use a test WSL1 fixture")
	if err := fsFlag.Parse(args); err != nil {
		fmt.Fprintln(out, err)
		return 2
	}
	root := platform.RootFS()
	if *testWSL1 {
		root = fstest.MapFS{
			"proc/sys/kernel/osrelease": {Data: []byte("4.4.0-19041-Microsoft\n")},
			"etc/resolv.conf":           {Data: []byte("nameserver 172.20.0.1\n")},
		}
	}
	env, err := platform.Detect(root, platform.OSExecProbe{})
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	if err := platform.UnsupportedError(env); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	bin, _ := os.Executable()
	report := platform.RuntimeReport(env, bin)
	tools := map[string]bool{}
	for _, name := range []string{"wg", "wireguard-go", "ip", "resolvectl", "modprobe", "nft", "systemctl", "busctl", "wslinfo"} {
		_, err := exec.LookPath(name)
		tools[name] = err == nil
	}
	report["tools"] = tools
	st := store.Open()
	report["credential_storage"] = store.BackendInfo(st)
	if err := store.Check(st); err != nil {
		report["credential_storage_error"] = err.Error()
	}
	report["protection"] = map[string]string{
		"scope":           "this Linux distribution; Windows host protection is not claimed",
		"boot_protection": "unverified",
		"inspect":         "pvpn protection status",
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	return 0
}
