package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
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

// bringUpTunnel owns the switching sequence shared by API-generated and
// imported configurations. Any non-disconnected tunnel state is fully cleaned
// before the replacement starts, and a failed down never falls through to up.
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

func disconnectOwnedTunnel(ctx context.Context, tunnel ownedTunnel) error {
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
	kp, err := loadKeyPair(st)
	if err != nil {
		return vpn.WireGuardConfig{}, err
	}
	if _, err := client.RegisterKey(ctx, kp); err != nil {
		return vpn.WireGuardConfig{}, fmt.Errorf("register key: %w", err)
	}
	acct, _ := client.VPNAccount(ctx)
	all, err := client.Logicals(ctx)
	if err != nil {
		return vpn.WireGuardConfig{}, err
	}
	logical, err := pickServer(all, target, acct.MaxTier)
	if err != nil {
		return vpn.WireGuardConfig{}, err
	}
	return vpn.BuildConfig(kp, logical, api.PhysicalServer{}, vpn.Options{})
}

func runConnect(args []string, out io.Writer) int {
	fsFlag := flag.NewFlagSet("connect", flag.ContinueOnError)
	fsFlag.SetOutput(io.Discard)
	baseURL := fsFlag.String("base-url", api.DefaultBaseURL, "Proton API base URL")
	if err := fsFlag.Parse(args); err != nil {
		fmt.Fprintln(out, err)
		return 2
	}
	if fsFlag.NArg() != 1 {
		fmt.Fprintln(out, "usage: pvpn connect <server-name|country>")
		return 2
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
	if os.Geteuid() == 0 {
		return connectDirect(cfg, out)
	}
	h, err := helper.Ensure(ctx)
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	st2, err := bringUpOwnedTunnel(ctx, cfg, h)
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	printStatus(out, st2)
	return 0
}

func connectDirect(cfg vpn.WireGuardConfig, out io.Writer) int {
	env, err := platform.Detect(platform.RootFS(), platform.OSExecProbe{})
	if err == nil {
		err = platform.UnsupportedError(env)
	}
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	engine := vpn.NewEngine(env)
	_ = engine.ReconcileStaleState()
	if err := engine.Up(cfg); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	st, _ := engine.Status()
	printStatus(out, st)
	return 0
}

func runDisconnect(args []string, out io.Writer) int {
	fsFlag := flag.NewFlagSet("disconnect", flag.ContinueOnError)
	fsFlag.SetOutput(io.Discard)
	if err := fsFlag.Parse(args); err != nil {
		fmt.Fprintln(out, err)
		return 2
	}
	ctx := context.Background()
	if os.Geteuid() == 0 {
		env, err := platform.Detect(platform.RootFS(), platform.OSExecProbe{})
		if err != nil {
			fmt.Fprintln(out, err)
			return 1
		}
		engine := vpn.NewEngine(env)
		if err := engine.Down(); err != nil {
			fmt.Fprintln(out, err)
			return 1
		}
		fmt.Fprintln(out, "disconnected")
		return 0
	}
	h, err := helper.Dial(ctx)
	if err != nil {
		fmt.Fprintln(out, "nothing to disconnect:", err)
		return 1
	}
	if err := disconnectOwnedTunnel(ctx, h); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	fmt.Fprintln(out, "disconnected")
	return 0
}

func runStatus(args []string, out io.Writer) int {
	ctx := context.Background()
	h, err := helper.Dial(ctx)
	if err != nil {
		fmt.Fprintln(out, "disconnected (helper not running)")
		return 0
	}
	st, err := statusOwnedTunnel(ctx, h)
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	printStatus(out, st)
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
}
