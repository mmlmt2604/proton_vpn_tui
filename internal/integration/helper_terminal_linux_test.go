//go:build integration && linux

package integration

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const altScreenEnter = "\x1b[?1049h"

// TestHelperStartupPreservesTerminalSettings verifies that launching pvpn tui
// as a normal user (both when it must spawn the privileged helper via sudo and
// when the helper is already running) leaves the controlling terminal settings
// unchanged, leaves no sudo process behind, and keeps the helper listening.
//
// Run on Linux/WSL2 as a normal user with passwordless sudo:
//
//	PROTON_VPN_TUI_E2E=1 go test -tags=integration -run TestHelperStartupPreservesTerminalSettings ./internal/integration -v
func TestHelperStartupPreservesTerminalSettings(t *testing.T) {
	if os.Getenv("PROTON_VPN_TUI_E2E") != "1" {
		t.Skip("set PROTON_VPN_TUI_E2E=1 as a normal user on Linux with passwordless sudo")
	}
	if os.Geteuid() == 0 {
		t.Skip("must run as a non-root user so pvpn spawns the helper through sudo")
	}
	requirePasswordlessSudo(t)

	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "pvpn")
	build := exec.Command("go", "build", "-o", binPath, "proton_vpn_tui/cmd/pvpn")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build pvpn: %v\n%s", err, string(out))
	}

	sockPath := filepath.Join(tmpDir, "helper.sock")
	configDir := filepath.Join(tmpDir, "config")

	stopExistingHelpers(t)
	t.Cleanup(func() {
		stopExistingHelpers(t)
	})

	if !t.Run("cold_start_spawns_helper", func(t *testing.T) {
		runTUIInPTYAndAssert(t, binPath, sockPath, configDir)
	}) {
		return
	}

	t.Run("warm_start_reuses_helper", func(t *testing.T) {
		runTUIInPTYAndAssert(t, binPath, sockPath, configDir)
	})
}

func attachPTY(cmd *exec.Cmd, slave *os.File) {
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
}

func requirePasswordlessSudo(t *testing.T) {
	t.Helper()
	// The invoking terminal may have a cached sudo ticket that the TUI's
	// fresh controlling terminal won't share. Check before stopping helpers.
	master, slave, err := openPTY()
	if err != nil {
		t.Fatalf("open sudo probe pty: %v", err)
	}
	defer master.Close()
	defer slave.Close()
	cmd := exec.Command("sudo", "-n", "true")
	attachPTY(cmd, slave)
	if err := cmd.Run(); err != nil {
		t.Skipf("passwordless sudo is required on a fresh PTY (sudo -n true: %v)", err)
	}
}

func runTUIInPTYAndAssert(t *testing.T, binPath, sockPath, configDir string) {
	t.Helper()

	master, slave, err := openPTY()
	if err != nil {
		t.Fatalf("open pty: %v", err)
	}
	defer master.Close()
	defer slave.Close()

	if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 80}); err != nil {
		t.Fatalf("set pty winsize: %v", err)
	}

	before, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatalf("read initial termios: %v", err)
	}
	if before.Lflag&unix.ECHO == 0 {
		t.Fatalf("initial pty termios unexpectedly has ECHO disabled: %+v", *before)
	}

	cmd := exec.Command(binPath, "tui")
	attachPTY(cmd, slave)
	cmd.Env = append(os.Environ(),
		"PVPN_HELPER_SOCKET="+sockPath,
		"XDG_CONFIG_HOME="+configDir,
		"TERM=xterm-256color",
	)

	if err := cmd.Start(); err != nil {
		t.Fatalf("start pvpn tui: %v", err)
	}

	var outputMu sync.Mutex
	var outputBuf bytes.Buffer
	altScreenCh := make(chan struct{})
	var altScreenOnce sync.Once
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		buf := make([]byte, 4096)
		for {
			n, readErr := master.Read(buf)
			if n > 0 {
				outputMu.Lock()
				outputBuf.Write(buf[:n])
				sawAlt := bytes.Contains(outputBuf.Bytes(), []byte(altScreenEnter))
				outputMu.Unlock()
				if sawAlt {
					altScreenOnce.Do(func() { close(altScreenCh) })
				}
			}
			if readErr != nil {
				return
			}
		}
	}()

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	getOutput := func() string {
		outputMu.Lock()
		defer outputMu.Unlock()
		return outputBuf.String()
	}

	// Wait until Bubble Tea enters the alternate screen.
	select {
	case <-altScreenCh:
	case err := <-waitCh:
		t.Fatalf("pvpn tui exited before entering alt screen: err=%v\noutput=%q", err, getOutput())
	case <-time.After(20 * time.Second):
		_ = cmd.Process.Kill()
		<-waitCh
		t.Fatalf("timed out waiting for alt screen\noutput=%q", getOutput())
	}

	// Send Ctrl+C and retry briefly in case a lingering sudo process steals input
	// on the unpatched code path.
	if _, err := master.Write([]byte{0x03}); err != nil {
		t.Fatalf("send ctrl+c: %v", err)
	}
	retry := time.NewTicker(250 * time.Millisecond)
	defer retry.Stop()
	exitDeadline := time.NewTimer(15 * time.Second)
	defer exitDeadline.Stop()

	var waitErr error
waitLoop:
	for {
		select {
		case waitErr = <-waitCh:
			break waitLoop
		case <-retry.C:
			_, _ = master.Write([]byte{0x03})
		case <-exitDeadline.C:
			_ = cmd.Process.Kill()
			<-waitCh
			t.Fatalf("timed out waiting for pvpn tui to exit after ctrl+c\noutput=%q", getOutput())
		}
	}

	if waitErr != nil {
		t.Fatalf("pvpn tui exited with error: %v\noutput=%q", waitErr, getOutput())
	}

	after, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatalf("read termios after exit: %v", err)
	}

	// Stop the PTY reader now that the child has exited and termios was read.
	_ = master.Close()
	<-readerDone

	if !reflect.DeepEqual(*after, *before) {
		t.Errorf("terminal settings changed after pvpn tui exited:\n before: %+v (ECHO=%v, ICANON=%v)\n  after: %+v (ECHO=%v, ICANON=%v)",
			*before, before.Lflag&unix.ECHO != 0, before.Lflag&unix.ICANON != 0,
			*after, after.Lflag&unix.ECHO != 0, after.Lflag&unix.ICANON != 0)
	}

	if lingering := findSudoHelperProcesses(binPath); len(lingering) > 0 {
		t.Errorf("sudo helper process still running after pvpn tui exited: %v", lingering)
	}

	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(context.Background(), "unix", sockPath)
	if err != nil {
		t.Errorf("helper socket %s not accepting connections after pvpn tui exited: %v", sockPath, err)
	} else {
		_ = conn.Close()
	}
}

func openPTY() (*os.File, *os.File, error) {
	masterFd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open /dev/ptmx: %w", err)
	}
	if err := unix.IoctlSetPointerInt(masterFd, unix.TIOCSPTLCK, 0); err != nil {
		_ = unix.Close(masterFd)
		return nil, nil, fmt.Errorf("unlock pty: %w", err)
	}
	ptsNum, err := unix.IoctlGetInt(masterFd, unix.TIOCGPTN)
	if err != nil {
		_ = unix.Close(masterFd)
		return nil, nil, fmt.Errorf("query pts number: %w", err)
	}
	slavePath := fmt.Sprintf("/dev/pts/%d", ptsNum)
	slaveFd, err := unix.Open(slavePath, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if err != nil {
		_ = unix.Close(masterFd)
		return nil, nil, fmt.Errorf("open %s: %w", slavePath, err)
	}
	return os.NewFile(uintptr(masterFd), "/dev/ptmx"), os.NewFile(uintptr(slaveFd), slavePath), nil
}

type procMatch struct {
	pid     int
	cmdline string
}

func findMatchingProcs(match func(argv []string) bool) []procMatch {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	self := os.Getpid()
	var matches []procMatch
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == self {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue
		}
		parts := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
		if len(parts) == 0 {
			continue
		}
		if match(parts) {
			matches = append(matches, procMatch{
				pid:     pid,
				cmdline: strings.Join(parts, " "),
			})
		}
	}
	return matches
}

func findSudoHelperProcesses(binPath string) []procMatch {
	return findMatchingProcs(func(argv []string) bool {
		if filepath.Base(argv[0]) != "sudo" {
			return false
		}
		hasPVPN := false
		hasHelper := false
		for _, arg := range argv[1:] {
			if arg == binPath || filepath.Base(arg) == "pvpn" {
				hasPVPN = true
			}
			if arg == "helper" {
				hasHelper = true
			}
		}
		return hasPVPN && hasHelper
	})
}

func findHelperProcesses() []procMatch {
	return findMatchingProcs(func(argv []string) bool {
		if len(argv) >= 2 && filepath.Base(argv[0]) == "pvpn" && argv[1] == "helper" {
			return true
		}
		if filepath.Base(argv[0]) == "sudo" {
			hasPVPN := false
			hasHelper := false
			for _, arg := range argv[1:] {
				if filepath.Base(arg) == "pvpn" {
					hasPVPN = true
				}
				if arg == "helper" {
					hasHelper = true
				}
			}
			return hasPVPN && hasHelper
		}
		return false
	})
}

func stopExistingHelpers(t *testing.T) {
	t.Helper()
	procs := findHelperProcesses()
	if len(procs) == 0 {
		return
	}
	args := []string{"-n", "kill", "-TERM"}
	for _, p := range procs {
		args = append(args, strconv.Itoa(p.pid))
	}
	if err := exec.Command("sudo", args...).Run(); err != nil {
		// Ignore races where a matched process already exited.
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("stop existing helper: %v", err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(findHelperProcesses()) == 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("existing helper processes did not stop: %v", findHelperProcesses())
}
