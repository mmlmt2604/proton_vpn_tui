package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"proton_vpn_tui/internal/api"
	pvpncrypto "proton_vpn_tui/internal/crypto"
	"proton_vpn_tui/internal/helper"
	"proton_vpn_tui/internal/platform"
	"proton_vpn_tui/internal/profile"
	"proton_vpn_tui/internal/store"
	"proton_vpn_tui/internal/vpn"
)

const strictKillSwitchWarning = "strict kill switch enabled: initial lookups and API requests precede protection; once armed, direct IPv4, IPv6, DNS, LAN, and SSH traffic will be blocked until `pvpn disconnect`"

type bringUpFunc func(context.Context, vpn.WireGuardConfig) (vpn.ConnectionStatus, error)

type tunnelOps struct {
	status func(context.Context) (vpn.ConnectionStatus, error)
	down   func(context.Context) error
	up     func(context.Context, vpn.WireGuardConfig) error
}

type ownedTunnel interface {
	Status(context.Context) (vpn.ConnectionStatus, error)
	Down(context.Context) error
	Up(context.Context, vpn.WireGuardConfig) error
	Close() error
	Abort() error
}

type strictOwnedTunnel interface {
	Connect(context.Context, vpn.WireGuardConfig, bool) (vpn.ConnectionStatus, error)
	Disconnect(context.Context) error
	Close() error
}

type bringUpMutationError struct {
	err error
}

func (e *bringUpMutationError) Error() string { return e.err.Error() }
func (e *bringUpMutationError) Unwrap() error { return e.err }

func mutationAttempted(err error) bool {
	var mutationErr *bringUpMutationError
	return errors.As(err, &mutationErr)
}

func mutatedBringUpError(err error) error {
	return &bringUpMutationError{err: err}
}

// bringUpTunnel owns the standard switching sequence shared by API-generated
// and imported configurations. Any non-disconnected tunnel state is fully
// cleaned before the replacement starts, and a failed down never falls through
// to up.
func bringUpTunnel(ctx context.Context, cfg vpn.WireGuardConfig, ops tunnelOps) (vpn.ConnectionStatus, error) {
	current, err := ops.status(ctx)
	if err != nil {
		return vpn.ConnectionStatus{}, fmt.Errorf("read tunnel status before bring-up: %w", err)
	}
	if current.State != vpn.StateDisconnected {
		if err := ops.down(ctx); err != nil {
			return vpn.ConnectionStatus{}, mutatedBringUpError(fmt.Errorf("stop existing tunnel: %w", err))
		}
	}
	if err := ops.up(ctx, cfg); err != nil {
		rollbackErr := ops.down(ctx)
		return vpn.ConnectionStatus{}, mutatedBringUpError(errors.Join(
			fmt.Errorf("bring up tunnel: %w", err),
			wrapRollbackError(rollbackErr),
		))
	}
	status, err := ops.status(ctx)
	if err != nil {
		rollbackErr := ops.down(ctx)
		return vpn.ConnectionStatus{}, mutatedBringUpError(errors.Join(
			fmt.Errorf("read tunnel status after bring-up: %w", err),
			wrapRollbackError(rollbackErr),
		))
	}
	if status.State != vpn.StateConnected {
		rollbackErr := ops.down(ctx)
		return vpn.ConnectionStatus{}, mutatedBringUpError(errors.Join(
			fmt.Errorf("tunnel state after bring-up is %d, want connected", status.State),
			wrapRollbackError(rollbackErr),
		))
	}
	return status, nil
}

func wrapRollbackError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("roll back tunnel: %w", err)
}

func bringUpOwnedTunnel(ctx context.Context, cfg vpn.WireGuardConfig, tunnel ownedTunnel) (vpn.ConnectionStatus, error) {
	status, err := bringUpTunnel(ctx, cfg, tunnelOps{
		status: tunnel.Status,
		down:   tunnel.Down,
		up:     tunnel.Up,
	})
	if err != nil {
		var ownershipErr error
		if mutationAttempted(err) {
			ownershipErr = tunnel.Abort()
		} else {
			ownershipErr = tunnel.Close()
		}
		return vpn.ConnectionStatus{}, errors.Join(err, ownershipErr)
	}
	if err := tunnel.Close(); err != nil {
		return vpn.ConnectionStatus{}, fmt.Errorf("detach helper after bring-up: %w", err)
	}
	return status, nil
}

// connectStrictOwnedTunnel delegates strict connect/switch directly to the
// helper's single atomic connect RPC without client-side down/up or rollback.
func connectStrictOwnedTunnel(ctx context.Context, cfg vpn.WireGuardConfig, tunnel strictOwnedTunnel) (vpn.ConnectionStatus, error) {
	resolved, err := resolveStrictEndpoint(ctx, cfg.Endpoint, defaultLookupIPv4)
	if err != nil {
		_ = tunnel.Close()
		return vpn.ConnectionStatus{}, err
	}
	cfg.Endpoint = resolved
	status, connectErr := tunnel.Connect(ctx, cfg, true)
	closeErr := tunnel.Close()
	if connectErr != nil {
		return status, errors.Join(connectErr, wrapCloseError(closeErr))
	}
	if closeErr != nil {
		return status, fmt.Errorf("detach helper after strict connect: %w", closeErr)
	}
	return status, nil
}

func disconnectOwnedTunnel(ctx context.Context, tunnel ownedTunnel) error {
	if strict, ok := tunnel.(strictOwnedTunnel); ok {
		err := strict.Disconnect(ctx)
		closeErr := strict.Close()
		if err != nil {
			return errors.Join(fmt.Errorf("disconnect tunnel: %w", err), wrapCloseError(closeErr))
		}
		if closeErr != nil {
			return fmt.Errorf("detach helper after disconnect: %w", closeErr)
		}
		return nil
	}
	if err := tunnel.Down(ctx); err != nil {
		return errors.Join(
			fmt.Errorf("disconnect tunnel: %w", err),
			wrapAbortError(tunnel.Abort()),
		)
	}
	if err := tunnel.Close(); err != nil {
		return fmt.Errorf("detach helper after disconnect: %w", err)
	}
	return nil
}

func statusOwnedTunnel(ctx context.Context, tunnel ownedTunnel) (vpn.ConnectionStatus, error) {
	status, statusErr := tunnel.Status(ctx)
	closeErr := tunnel.Close()
	return status, errors.Join(statusErr, wrapCloseError(closeErr))
}

func wrapAbortError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("abort helper ownership: %w", err)
}

func wrapCloseError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("detach helper: %w", err)
}

func defaultLookupIPv4(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip4", host)
}

// resolveStrictEndpoint resolves a WireGuard endpoint hostname to one numeric
// IPv4 address so the exact same numeric IP:port is passed to both WireGuard
// and the nftables filter.
func resolveStrictEndpoint(ctx context.Context, endpoint string, lookup func(context.Context, string) ([]net.IP, error)) (string, error) {
	endpoint = strings.TrimSpace(endpoint)
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || host == "" || port == "" {
		return "", fmt.Errorf("strict kill switch requires a valid endpoint host:port, got %q", endpoint)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !addr.Is4() || addr.IsUnspecified() {
			return "", fmt.Errorf("strict kill switch requires an IPv4 WireGuard peer endpoint, got %q", endpoint)
		}
		return net.JoinHostPort(addr.String(), port), nil
	}
	if lookup == nil {
		lookup = defaultLookupIPv4
	}
	ips, err := lookup(ctx, host)
	if err != nil {
		return "", fmt.Errorf("resolve WireGuard endpoint %q to IPv4 before arming kill switch: %w", host, err)
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil && !v4.IsUnspecified() {
			return net.JoinHostPort(v4.String(), port), nil
		}
	}
	return "", fmt.Errorf("WireGuard endpoint %q did not resolve to any IPv4 address", host)
}

func validateStrictEnvironment(env platform.Env, lookPath func(string) (string, error)) error {
	if env.Kind != platform.EnvLinux {
		return fmt.Errorf("strict kill switch is only supported on native Linux (detected %s)", env.Kind)
	}
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if _, err := lookPath("nft"); err != nil {
		return fmt.Errorf("strict kill switch requires nftables (`nft` not found on PATH): %w", err)
	}
	return nil
}

// newConnectors keeps configuration acquisition separate from tunnel
// switching while ensuring both connection modes use the same bring-up path.
func newConnectors(
	buildConfig func(context.Context, string) (vpn.WireGuardConfig, error),
	bringUp bringUpFunc,
) (
	func(context.Context, api.LogicalServer) (vpn.ConnectionStatus, error),
	func(context.Context, profile.Profile) (vpn.ConnectionStatus, error),
) {
	connectAPI := func(ctx context.Context, server api.LogicalServer) (vpn.ConnectionStatus, error) {
		cfg, err := buildConfig(ctx, server.Name)
		if err != nil {
			return vpn.ConnectionStatus{}, err
		}
		return bringUp(ctx, cfg)
	}
	connectProfile := func(ctx context.Context, imported profile.Profile) (vpn.ConnectionStatus, error) {
		imported.Config.ServerName = imported.Name
		return bringUp(ctx, imported.Config)
	}
	return connectAPI, connectProfile
}

func loadKeyPair(st store.Store) (pvpncrypto.KeyPair, error) {
	seed, err := st.LoadSeed()
	if err != nil {
		kp, err := pvpncrypto.NewKeyPair()
		if err != nil {
			return pvpncrypto.KeyPair{}, err
		}
		if err := st.SaveSeed(kp.Ed25519Priv.Seed()); err != nil {
			return pvpncrypto.KeyPair{}, err
		}
		return kp, nil
	}
	return pvpncrypto.FromSeed(seed)
}

// pickServer resolves target as an exact logical name (e.g. "NL#42") or as a
// country/name prefix (e.g. "NL"), choosing the least-loaded online server
// within the account's tier.
func pickServer(all []api.LogicalServer, target string, maxTier int) (api.LogicalServer, error) {
	for _, s := range all {
		if strings.EqualFold(s.Name, target) {
			return s, nil
		}
	}
	best := api.LogicalServer{Load: -1}
	for _, s := range all {
		if s.Status != 1 || s.Tier > maxTier {
			continue
		}
		if !strings.EqualFold(s.ExitCountry, target) && !strings.HasPrefix(strings.ToLower(s.Name), strings.ToLower(target)) {
			continue
		}
		if best.Load < 0 || s.Load < best.Load {
			best = s
		}
	}
	if best.Load < 0 {
		return api.LogicalServer{}, fmt.Errorf("no accessible online server matches %q", target)
	}
	return best, nil
}

func buildConnectConfig(ctx context.Context, st store.Store, client *api.Client, target string) (vpn.WireGuardConfig, error) {
	acct, err := loadVPNAccount(ctx, client)
	if err != nil {
		return vpn.WireGuardConfig{}, err
	}
	all, err := client.Logicals(ctx)
	if err != nil {
		return vpn.WireGuardConfig{}, err
	}
	logical, err := pickServer(all, target, acct.MaxTier)
	if err != nil {
		return vpn.WireGuardConfig{}, err
	}
	kp, err := loadKeyPair(st)
	if err != nil {
		return vpn.WireGuardConfig{}, err
	}
	if _, err := client.RegisterKey(ctx, kp); err != nil {
		return vpn.WireGuardConfig{}, fmt.Errorf("register key: %w", err)
	}
	return vpn.BuildConfig(kp, logical, api.PhysicalServer{}, vpn.Options{})
}

func runConnect(args []string, out io.Writer) int {
	fsFlag := flag.NewFlagSet("connect", flag.ContinueOnError)
	fsFlag.SetOutput(io.Discard)
	baseURL := fsFlag.String("base-url", api.DefaultBaseURL, "Proton API base URL")
	killSwitch := fsFlag.Bool("kill-switch", false, "enable strict session kill switch until explicit disconnect")
	if err := fsFlag.Parse(args); err != nil {
		fmt.Fprintln(out, err)
		return 2
	}
	if fsFlag.NArg() != 1 {
		fmt.Fprintln(out, "usage: pvpn connect [--kill-switch] <server-name|country>")
		return 2
	}
	if *killSwitch {
		env, err := platform.Detect(platform.RootFS(), platform.OSExecProbe{})
		if err != nil {
			fmt.Fprintln(out, err)
			return 1
		}
		if err := validateStrictEnvironment(env, exec.LookPath); err != nil {
			fmt.Fprintln(out, err)
			return 1
		}
		fmt.Fprintln(out, strictKillSwitchWarning)
	}
	st := store.Open()
	client, err := authedClient(*baseURL, st)
	if err != nil {
		fmt.Fprintln(out, "not logged in")
		return 1
	}
	ctx := context.Background()
	cfg, err := buildConnectConfig(ctx, st, client, fsFlag.Arg(0))
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	h, err := helper.Ensure(ctx)
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}

	strict := *killSwitch
	if !strict {
		// Inherit active strict protection when switching from a later CLI invocation.
		if cur, err := h.Status(ctx); err == nil && cur.Protection.IsStrict() {
			strict = true
		}
	}

	var st2 vpn.ConnectionStatus
	if strict {
		st2, err = connectStrictOwnedTunnel(ctx, cfg, h)
	} else {
		st2, err = bringUpOwnedTunnel(ctx, cfg, h)
	}
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	printStatus(out, st2)
	return 0
}

type disconnectHelperOps struct {
	Dial   func(context.Context) (ownedTunnel, error)
	Ensure func(context.Context) (ownedTunnel, error)
}

func runDisconnect(args []string, out io.Writer) int {
	return runDisconnectWithOps(args, out, disconnectHelperOps{
		Dial: func(ctx context.Context) (ownedTunnel, error) {
			return helper.Dial(ctx)
		},
		Ensure: func(ctx context.Context) (ownedTunnel, error) {
			return helper.Ensure(ctx)
		},
	})
}

func runDisconnectWithOps(args []string, out io.Writer, ops disconnectHelperOps) int {
	fsFlag := flag.NewFlagSet("disconnect", flag.ContinueOnError)
	fsFlag.SetOutput(io.Discard)
	if err := fsFlag.Parse(args); err != nil {
		fmt.Fprintln(out, err)
		return 2
	}
	ctx := context.Background()
	h, err := ops.Dial(ctx)
	if err != nil {
		// Restart a missing helper so recovery and strict kill-switch release remain
		// reachable even after a helper crash or SIGKILL.
		h, err = ops.Ensure(ctx)
		if err != nil {
			fmt.Fprintln(out, "cannot reach or start helper for disconnect:", err)
			return 1
		}
	}
	if err := disconnectOwnedTunnel(ctx, h); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	fmt.Fprintln(out, "disconnected")
	return 0
}

type statusHelperOps struct {
	Dial       func(context.Context) (ownedTunnel, error)
	MarkerPath string
}

func runStatus(args []string, out io.Writer) int {
	return runStatusWithOps(args, out, statusHelperOps{
		Dial: func(ctx context.Context) (ownedTunnel, error) {
			return helper.Dial(ctx)
		},
		MarkerPath: vpn.DefaultSessionMarkerPath,
	})
}

func runStatusWithOps(args []string, out io.Writer, ops statusHelperOps) int {
	ctx := context.Background()
	h, err := ops.Dial(ctx)
	if err != nil {
		if ops.MarkerPath != "" {
			if _, statErr := os.Stat(ops.MarkerPath); statErr == nil || !errors.Is(statErr, os.ErrNotExist) {
				fmt.Fprintf(out, "Protection unknown (helper unreachable: %v)\n", err)
				return 1
			}
		}
		fmt.Fprintln(out, "disconnected (helper not running)")
		return 0
	}
	st, err := statusOwnedTunnel(ctx, h)
	if err != nil {
		fmt.Fprintf(out, "Protection unknown (helper contact failed: %v)\n", err)
		return 1
	}
	printStatus(out, st)
	if st.Protection == vpn.ProtectionUnknown {
		return 1
	}
	return 0
}

func printStatus(out io.Writer, st vpn.ConnectionStatus) {
	switch st.State {
	case vpn.StateConnected:
		fmt.Fprintf(out, "connected to %s via %s backend (up %s)\n", st.Server, st.Backend, time.Since(st.Since).Round(time.Second))
		if !st.LastHandshake.IsZero() {
			fmt.Fprintf(out, "last handshake %s ago, rx %d B, tx %d B\n", time.Since(st.LastHandshake).Round(time.Second), st.RxBytes, st.TxBytes)
		}
	case vpn.StateError:
		fmt.Fprintln(out, "error:", st.Err)
	default:
		fmt.Fprintln(out, "disconnected")
	}
	switch st.Protection {
	case vpn.ProtectionArmed:
		fmt.Fprintln(out, "protection: strict kill switch armed")
	case vpn.ProtectionBlocked:
		if st.ProtectionDetail != "" {
			fmt.Fprintf(out, "protection: Traffic blocked (%s)\n", st.ProtectionDetail)
		} else {
			fmt.Fprintln(out, "protection: Traffic blocked")
		}
	case vpn.ProtectionUnknown:
		if st.ProtectionDetail != "" {
			fmt.Fprintf(out, "protection: Protection unknown (%s)\n", st.ProtectionDetail)
		} else {
			fmt.Fprintln(out, "protection: Protection unknown")
		}
	}
}
