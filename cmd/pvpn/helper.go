package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"

	"proton_vpn_tui/internal/helper"
	"proton_vpn_tui/internal/platform"
	"proton_vpn_tui/internal/protection"
	"proton_vpn_tui/internal/vpn"
)

func runHelper(args []string, out io.Writer) int {
	fsFlag := flag.NewFlagSet("helper", flag.ContinueOnError)
	fsFlag.SetOutput(io.Discard)
	socket := fsFlag.String("socket", helper.SocketPath(), "unix socket path")
	allowedUID := fsFlag.Int("allowed-uid", defaultAllowedUID(), "client UID allowed to control the tunnel")
	if err := fsFlag.Parse(args); err != nil {
		fmt.Fprintln(out, err)
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(out, "helper must run as root (try: sudo pvpn helper)")
		return 1
	}
	env, err := platform.Detect(platform.RootFS(), platform.OSExecProbe{})
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	if err := platform.UnsupportedError(env); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	if err := prepareHelperRuntimeDir(filepath.Dir(helper.EngineLockPath)); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	lock, err := acquireHelperLock(helper.EngineLockPath)
	if err != nil {
		if errors.Is(err, errHelperAlreadyRunning) {
			fmt.Fprintf(out, "pvpn helper already running at %s\n", *socket)
			return 0
		}
		fmt.Fprintln(out, err)
		return 1
	}
	defer lock.Close()

	if err := protection.New().Restore(context.Background()); err != nil {
		fmt.Fprintln(out, "restore persistent protection:", err)
		return 1
	}
	engine := vpn.NewEngine(env)
	// Only the process holding the global engine lock may inspect or reconcile
	// the shared interface, routes, DNS, and recovery journal.
	if err := engine.ReconcileStaleState(); err != nil {
		fmt.Fprintln(out, "reconcile stale VPN state:", err)
		return 1
	}

	if err := os.MkdirAll(filepath.Dir(*socket), 0o755); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}

	// Holding the lock means any socket file left at this path belongs to a
	// helper that died without cleaning up; safe to replace.
	_ = os.Remove(*socket)
	ln, err := net.Listen("unix", *socket)
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	// The SO_PEERCRED UID check is the access control; the socket mode only
	// needs to let the allowed user connect.
	if err := os.Chmod(*socket, 0o666); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		helper.HandleSignal(engine)
		_ = ln.Close()
		_ = os.Remove(*socket)
		os.Exit(0)
	}()

	fmt.Fprintf(out, "pvpn helper listening on %s (allowed uid %d)\n", *socket, *allowedUID)
	// The helper outlives the CLI that spawned it via sudo and inherited its
	// stdin/stdout/stderr for the password prompt. Left attached, this root
	// daemon keeps the caller's terminal session open indefinitely, which
	// leaves the shell's terminal state (e.g. echo) corrupted once the
	// interactive session moves on. Detach now that the socket is ready.
	detachFromTerminal()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return 0
			}
			fmt.Fprintln(out, err)
			continue
		}
		uid, err := peerUID(conn)
		if err != nil {
			fmt.Fprintln(out, err)
			_ = conn.Close()
			continue
		}
		// One tunnel, one client at a time: serve synchronously.
		if err := helper.ServeConn(conn, engine, uid, *allowedUID); err != nil {
			fmt.Fprintln(out, err)
		}
	}
}

func prepareHelperRuntimeDir(path string) error {
	if err := os.MkdirAll(path, 0o755); err != nil {
		return err
	}
	return os.Chmod(path, 0o755)
}

// errHelperAlreadyRunning signals that another helper process currently owns
// the machine-wide pvpn engine.
var errHelperAlreadyRunning = errors.New("helper already running")

// acquireHelperLock takes an exclusive, non-blocking flock on the fixed global
// engine lock so alternate socket paths cannot create multiple helpers that
// mutate the same interface, route tables, DNS state, or recovery journal.
// Without this, two concurrent `pvpn tui`/`pvpn helper` invocations racing
// while no helper is up yet can each unlink and rebind the socket, orphaning
// whichever one loses the race as an unreachable background root process.
// The lock is released automatically by the kernel when this process's file
// descriptors close, including on crash, so there is nothing to reconcile on
// startup.
func acquireHelperLock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errHelperAlreadyRunning
		}
		return nil, err
	}
	return f, nil
}

// detachFromTerminal releases the controlling terminal this process inherited
// from the sudo command that spawned it, so the helper stops holding the
// caller's terminal fds open for its entire (indefinite) lifetime.
func detachFromTerminal() {
	_, _ = syscall.Setsid()
	devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return
	}
	defer devnull.Close()
	fd := int(devnull.Fd())
	_ = unix.Dup2(fd, int(os.Stdin.Fd()))
	_ = unix.Dup2(fd, int(os.Stdout.Fd()))
	_ = unix.Dup2(fd, int(os.Stderr.Fd()))
}

func defaultAllowedUID() int {
	if s := os.Getenv("SUDO_UID"); s != "" {
		if n, err := strconv.Atoi(s); err == nil {
			return n
		}
	}
	return os.Getuid()
}

func peerUID(conn net.Conn) (int, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return -1, errors.New("helper connection is not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return -1, err
	}
	if credErr != nil {
		return -1, credErr
	}
	return int(cred.Uid), nil
}
