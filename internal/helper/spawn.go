package helper

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"time"
)

const (
	ensureDialTimeout  = 5 * time.Second
	ensureDialInterval = 50 * time.Millisecond
)

// SocketPath is where the privileged helper listens. Overridable for tests
// and non-standard setups via PVPN_HELPER_SOCKET.
func SocketPath() string {
	if p := os.Getenv("PVPN_HELPER_SOCKET"); p != "" {
		return p
	}
	return "/run/pvpn/helper.sock"
}

const EngineLockPath = "/run/pvpn/engine.lock"

// Dial connects to an already-running helper without attempting to spawn one.
func Dial(ctx context.Context) (*HelperClient, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", SocketPath())
	if err != nil {
		return nil, fmt.Errorf("helper not running at %s (start it with `sudo pvpn helper` or run `pvpn connect` from a terminal): %w", SocketPath(), err)
	}
	return NewClient(conn), nil
}

type ensureOps struct {
	dial         func(context.Context) (*HelperClient, error)
	newCmd       func() (*exec.Cmd, error)
	attachStdio  bool
	dialTimeout  time.Duration
	dialInterval time.Duration
}

// Ensure returns a client connected to the privileged helper, spawning it via
// sudo when it is not already running. sudo may prompt for a password on the
// calling terminal and exits once the helper daemon reports readiness so the
// terminal is restored before callers proceed.
func Ensure(ctx context.Context) (*HelperClient, error) {
	return ensureWith(ctx, ensureOps{
		dial: Dial,
		newCmd: func() (*exec.Cmd, error) {
			exe, err := os.Executable()
			if err != nil {
				return nil, err
			}
			return helperCommand(exe, os.Geteuid(), os.Getuid()), nil
		},
		attachStdio:  true,
		dialTimeout:  ensureDialTimeout,
		dialInterval: ensureDialInterval,
	})
}

func ensureWith(ctx context.Context, ops ensureOps) (*HelperClient, error) {
	if c, err := ops.dial(ctx); err == nil {
		return c, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cmd, err := ops.newCmd()
	if err != nil {
		return nil, err
	}
	if ops.attachStdio {
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stderr
		cmd.Stderr = os.Stderr
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("spawn helper: %w", err)
	}
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("privileged helper exited before startup: %w", err)
	}
	return dialWithRetry(ctx, ops.dial, ops.dialTimeout, ops.dialInterval)
}

func dialWithRetry(
	ctx context.Context,
	dial func(context.Context) (*HelperClient, error),
	timeout time.Duration,
	interval time.Duration,
) (*HelperClient, error) {
	if interval <= 0 {
		interval = ensureDialInterval
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		c, err := dial(ctx)
		if err == nil {
			return c, nil
		}
		lastErr = err
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, fmt.Errorf("helper did not come up at %s: %w", SocketPath(), lastErr)
		}
		wait := interval
		if remaining < wait {
			wait = remaining
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func helperCommand(exe string, euid, uid int) *exec.Cmd {
	args := []string{exe, "helper",
		"--socket", SocketPath(),
		"--allowed-uid", strconv.Itoa(uid)}
	if euid == 0 {
		return exec.Command(args[0], args[1:]...)
	}
	return exec.Command("sudo", args...)
}
