package helper

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"time"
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

// Ensure returns a client connected to the privileged helper, spawning it via
// sudo when it is not already running. sudo may prompt for a password on the
// calling terminal.
func Ensure(ctx context.Context) (*HelperClient, error) {
	if c, err := Dial(ctx); err == nil {
		return c, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := helperCommand(exe, os.Geteuid(), os.Getuid())
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("spawn helper: %w", err)
	}
	exited := make(chan error, 1)
	// The helper outlives this process; reap it and report early startup exits.
	go func() { exited <- cmd.Wait() }()

	return waitForHelper(ctx, time.Now().Add(60*time.Second), exited, Dial)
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

func waitForHelper(
	ctx context.Context,
	deadline time.Time,
	exited <-chan error,
	dial func(context.Context) (*HelperClient, error),
) (*HelperClient, error) {
	for {
		if c, err := dial(ctx); err == nil {
			return c, nil
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, fmt.Errorf("helper did not come up at %s", SocketPath())
		}
		if remaining > 200*time.Millisecond {
			remaining = 200 * time.Millisecond
		}
		timer := time.NewTimer(remaining)
		select {
		case err := <-exited:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			if err == nil {
				return nil, errors.New("privileged helper exited before startup")
			}
			return nil, fmt.Errorf("privileged helper exited before startup: %w", err)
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
