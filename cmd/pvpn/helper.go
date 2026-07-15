package main

import (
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
	engine := vpn.NewEngine(env)
	// A leftover journal means a previous helper died mid-tunnel; clean up.
	_ = engine.ReconcileStaleState()

	if err := os.MkdirAll(filepath.Dir(*socket), 0o755); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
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
