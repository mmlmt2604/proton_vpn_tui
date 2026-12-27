package main

import (
	"bytes"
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
	"proton_vpn_tui/internal/vpn"
)

func runHelper(args []string, out io.Writer) int {
	fsFlag := flag.NewFlagSet("helper", flag.ContinueOnError)
	fsFlag.SetOutput(io.Discard)
	socket := fsFlag.String("socket", helper.SocketPath(), "unix socket path")
	allowedUID := fsFlag.Int("allowed-uid", defaultAllowedUID(), "client UID allowed to control the tunnel")
	readyFD := fsFlag.Int("ready-fd", -1, "internal readiness pipe file descriptor")
	if err := fsFlag.Parse(args); err != nil {
		fmt.Fprintln(out, err)
		return 2
	}
	if *readyFD >= 0 {
		return runHelperDaemon(*socket, *allowedUID, *readyFD)
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(out, "helper must run as root (try: sudo pvpn helper)")
		return 1
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	return launchHelperDaemon(helperLaunchConfig{
		exe: exe,
		args: []string{
			"helper",
			"--socket", *socket,
			"--allowed-uid", strconv.Itoa(*allowedUID),
			"--ready-fd", "3",
		},
		timeout: helperLaunchTimeout,
	}, out)
}

func runHelperDaemon(socket string, allowedUID int, readyFD int) int {
	// Mark the readiness pipe close-on-exec before any other work so child
	// processes (such as wireguard-go) cannot inherit it and hold it open.
	readyPipe, err := openReadyPipe(readyFD)
	if err != nil {
		return 1
	}
	defer func() {
		if readyPipe != nil {
			_ = readyPipe.Close()
		}
	}()

	var startupBuf bytes.Buffer
	sendReport := func(ready bool) {
		if readyPipe == nil {
			return
		}
		// Ignore write errors because the launcher may have timed out and closed
		// the read end of the pipe.
		_ = writeStartupReport(readyPipe, startupReport{
			Ready:  ready,
			Output: startupBuf.String(),
		})
		_ = readyPipe.Close()
		readyPipe = nil
	}
	fail := func(args ...any) int {
		fmt.Fprintln(&startupBuf, args...)
		sendReport(false)
		return 1
	}

	if os.Geteuid() != 0 {
		return fail("helper must run as root (try: sudo pvpn helper)")
	}
	env, err := platform.Detect(platform.RootFS(), platform.OSExecProbe{})
	if err != nil {
		return fail(err)
	}
	if err := platform.UnsupportedError(env); err != nil {
		return fail(err)
	}
	if err := os.MkdirAll(filepath.Dir(helper.EngineLockPath), 0o755); err != nil {
		return fail(err)
	}
	lock, err := acquireHelperLock(helper.EngineLockPath)
	if err != nil {
		if errors.Is(err, errHelperAlreadyRunning) {
			fmt.Fprintf(&startupBuf, "pvpn helper already running at %s\n", socket)
			sendReport(true)
			return 0
		}
		return fail(err)
	}
	defer lock.Close()

	engine := vpn.NewEngine(env)
	// Only the process holding the global engine lock may inspect or reconcile
	// the shared interface, routes, DNS, and recovery journal. When strict
	// protection is active or unknown, keep the socket open even on cleanup
	// failure so status and disconnect recovery remain reachable.
	if err := engine.ReconcileStaleState(); err != nil {
		fmt.Fprintln(&startupBuf, "reconcile stale VPN state:", err)
		if !engine.NeedsRecoverySocket() {
			sendReport(false)
			return 1
		}
	}

	if err := os.MkdirAll(filepath.Dir(socket), 0o755); err != nil {
		return fail(err)
	}

	// Holding the lock means any socket file left at this path belongs to a
	// helper that died without cleaning up; safe to replace.
	_ = os.Remove(socket)
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return fail(err)
	}
	// The SO_PEERCRED UID check is the access control; the socket mode only
	// needs to let the allowed user connect.
	if err := os.Chmod(socket, 0o666); err != nil {
		_ = ln.Close()
		_ = os.Remove(socket)
		return fail(err)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		helper.HandleSignal(engine)
		_ = ln.Close()
		_ = os.Remove(socket)
		os.Exit(0)
	}()

	fmt.Fprintf(&startupBuf, "pvpn helper listening on %s (allowed uid %d)\n", socket, allowedUID)
	sendReport(true)

	out := io.Discard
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
		if err := helper.ServeConn(conn, engine, uid, allowedUID); err != nil {
			fmt.Fprintln(out, err)
		}
	}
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

func defaultAllowedUID() int {
	if s := os.Getenv("SUDO_UID"); s != "" {
		if n, err := strconv.Atoi(s); err == nil {
			return n
		}
	}
	return os.Getuid()
}
