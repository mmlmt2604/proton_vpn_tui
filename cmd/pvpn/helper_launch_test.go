package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	envTestDaemonMode    = "PVPN_TEST_HELPER_DAEMON_MODE"
	envTestDaemonInfo    = "PVPN_TEST_HELPER_DAEMON_INFO"
	envTestGrandchildPID = "PVPN_TEST_HELPER_GRANDCHILD_PID"
)

// TestHelperDaemonProcess is the re-executed child entry point used by
// launchHelperDaemon tests. It is a no-op during normal test runs.
func TestHelperDaemonProcess(t *testing.T) {
	mode := os.Getenv(envTestDaemonMode)
	if mode == "" {
		return
	}

	switch mode {
	case "grandchild_sleep":
		time.Sleep(10 * time.Second)
		os.Exit(0)

	case "ready_listening":
		pipe, err := openReadyPipe(3)
		if err != nil {
			os.Exit(91)
		}
		flags, err := unix.FcntlInt(pipe.Fd(), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			os.Exit(92)
		}
		// Verify stdio is detached from any terminal and connected to /dev/null.
		devNullInfo, err := os.Stat(os.DevNull)
		if err != nil {
			os.Exit(93)
		}
		for _, f := range []*os.File{os.Stdin, os.Stdout, os.Stderr} {
			fi, err := f.Stat()
			if err != nil || !os.SameFile(fi, devNullInfo) {
				os.Exit(93)
			}
		}

		pid := os.Getpid()
		sid, err := unix.Getsid(0)
		if err != nil {
			os.Exit(94)
		}
		if infoPath := os.Getenv(envTestDaemonInfo); infoPath != "" {
			_ = os.WriteFile(infoPath, []byte(fmt.Sprintf("%d %d\n", pid, sid)), 0o600)
		}

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGTERM, os.Interrupt)

		_ = writeStartupReport(pipe, startupReport{
			Ready:  true,
			Output: "reconcile warning: stale state\npvpn helper listening on /tmp/test.sock\n",
		})
		_ = pipe.Close()

		select {
		case <-sigCh:
		case <-time.After(15 * time.Second):
		}
		os.Exit(0)

	case "already_running":
		pipe, err := openReadyPipe(3)
		if err != nil {
			os.Exit(91)
		}
		_ = writeStartupReport(pipe, startupReport{
			Ready:  true,
			Output: "pvpn helper already running at /tmp/test.sock\n",
		})
		_ = pipe.Close()
		os.Exit(0)

	case "startup_failed":
		pipe, err := openReadyPipe(3)
		if err != nil {
			os.Exit(91)
		}
		_ = writeStartupReport(pipe, startupReport{
			Ready:  false,
			Output: "reconcile stale VPN state: permission denied\n",
		})
		_ = pipe.Close()
		os.Exit(1)

	case "died_before_report":
		_, err := openReadyPipe(3)
		if err != nil {
			os.Exit(91)
		}
		// Spawn a long-lived grandchild to prove close-on-exec on fd 3 prevents
		// grandchildren from keeping the readiness pipe open when the daemon dies.
		grandchild := exec.Command(os.Args[0], "-test.run=^TestHelperDaemonProcess$")
		grandchild.Env = append(os.Environ(), envTestDaemonMode+"=grandchild_sleep")
		if err := grandchild.Start(); err != nil {
			os.Exit(95)
		}
		if pidPath := os.Getenv(envTestGrandchildPID); pidPath != "" {
			_ = os.WriteFile(pidPath, []byte(strconv.Itoa(grandchild.Process.Pid)), 0o600)
		}
		_ = grandchild.Process.Release()
		os.Exit(42)

	case "timeout_slow_daemon":
		pipe, err := openReadyPipe(3)
		if err != nil {
			os.Exit(91)
		}
		pid := os.Getpid()
		sid, err := unix.Getsid(0)
		if err != nil {
			os.Exit(94)
		}
		if infoPath := os.Getenv(envTestDaemonInfo); infoPath != "" {
			_ = os.WriteFile(infoPath, []byte(fmt.Sprintf("%d %d\n", pid, sid)), 0o600)
		}

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGTERM, os.Interrupt)

		// Sleep past the launcher's timeout, then attempt to write to the closed
		// pipe and continue running (verifying EPIPE is ignored).
		select {
		case <-sigCh:
			os.Exit(0)
		case <-time.After(400 * time.Millisecond):
		}
		_ = writeStartupReport(pipe, startupReport{Ready: true, Output: "late ready\n"})
		_ = pipe.Close()

		select {
		case <-sigCh:
		case <-time.After(15 * time.Second):
		}
		os.Exit(0)
	}
}

func helperLaunchTestConfig(mode string, extraEnv ...string) helperLaunchConfig {
	env := append(os.Environ(), envTestDaemonMode+"="+mode)
	env = append(env, extraEnv...)
	return helperLaunchConfig{
		exe:     os.Args[0],
		args:    []string{"-test.run=^TestHelperDaemonProcess$"},
		env:     env,
		timeout: 5 * time.Second,
	}
}

func readDaemonPIDAndSID(t *testing.T, infoPath string) (int, int) {
	t.Helper()
	raw, err := os.ReadFile(infoPath)
	if err != nil {
		t.Fatalf("read daemon info: %v", err)
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 2 {
		t.Fatalf("unexpected daemon info %q", string(raw))
	}
	pid, err := strconv.Atoi(fields[0])
	if err != nil {
		t.Fatalf("parse daemon pid: %v", err)
	}
	sid, err := strconv.Atoi(fields[1])
	if err != nil {
		t.Fatalf("parse daemon sid: %v", err)
	}
	return pid, sid
}

func cleanupProcess(t *testing.T, pid int) {
	t.Helper()
	t.Cleanup(func() {
		_ = unix.Kill(pid, syscall.SIGTERM)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			var status syscall.WaitStatus
			wpid, err := syscall.Wait4(pid, &status, syscall.WNOHANG, nil)
			if wpid == pid || err == syscall.ECHILD {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		_ = unix.Kill(pid, syscall.SIGKILL)
		var status syscall.WaitStatus
		_, _ = syscall.Wait4(pid, &status, 0, nil)
	})
}

func TestLaunchHelperDaemon_ReadyListeningOutlivesLauncherInOwnSession(t *testing.T) {
	infoPath := filepath.Join(t.TempDir(), "daemon.info")
	var out bytes.Buffer

	code := launchHelperDaemon(
		helperLaunchTestConfig("ready_listening", envTestDaemonInfo+"="+infoPath),
		&out,
	)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; output = %q", code, out.String())
	}
	if !strings.Contains(out.String(), "reconcile warning: stale state") {
		t.Fatalf("output %q missing recovery warning", out.String())
	}
	if !strings.Contains(out.String(), "pvpn helper listening") {
		t.Fatalf("output %q missing listening confirmation", out.String())
	}

	pid, sid := readDaemonPIDAndSID(t, infoPath)
	cleanupProcess(t, pid)

	if err := unix.Kill(pid, 0); err != nil {
		t.Fatalf("daemon pid %d is not alive after launcher returned: %v", pid, err)
	}
	parentSID, err := unix.Getsid(0)
	if err != nil {
		t.Fatalf("get parent sid: %v", err)
	}
	if sid != pid {
		t.Fatalf("daemon sid = %d, want daemon pid %d (session leader)", sid, pid)
	}
	if sid == parentSID {
		t.Fatalf("daemon sid = %d matches parent sid %d", sid, parentSID)
	}
}

func TestLaunchHelperDaemon_AlreadyRunningReturnsZero(t *testing.T) {
	var out bytes.Buffer
	code := launchHelperDaemon(helperLaunchTestConfig("already_running"), &out)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; output = %q", code, out.String())
	}
	if !strings.Contains(out.String(), "already running") {
		t.Fatalf("output %q missing already running message", out.String())
	}
}

func TestLaunchHelperDaemon_StartupFailedReturnsOneWithOutput(t *testing.T) {
	var out bytes.Buffer
	code := launchHelperDaemon(helperLaunchTestConfig("startup_failed"), &out)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1; output = %q", code, out.String())
	}
	if !strings.Contains(out.String(), "reconcile stale VPN state: permission denied") {
		t.Fatalf("output %q missing failure message", out.String())
	}
}

func TestLaunchHelperDaemon_DaemonDiedBeforeReportReturnsExitStatusEvenWithGrandchild(t *testing.T) {
	grandchildPath := filepath.Join(t.TempDir(), "grandchild.pid")
	var out bytes.Buffer
	started := time.Now()

	code := launchHelperDaemon(
		helperLaunchTestConfig("died_before_report", envTestGrandchildPID+"="+grandchildPath),
		&out,
	)

	if raw, err := os.ReadFile(grandchildPath); err == nil {
		if gpid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil {
			t.Cleanup(func() { _ = unix.Kill(gpid, syscall.SIGKILL) })
		}
	}

	if code != 1 {
		t.Fatalf("exit code = %d, want 1; output = %q", code, out.String())
	}
	if !strings.Contains(out.String(), "exit status 42") {
		t.Fatalf("output %q does not include daemon exit status 42", out.String())
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("launcher took %v; grandchild may have held readiness pipe open", elapsed)
	}
}

func TestLaunchHelperDaemon_TimeoutLeavesSlowDaemonRunning(t *testing.T) {
	infoPath := filepath.Join(t.TempDir(), "slow.info")
	cfg := helperLaunchTestConfig("timeout_slow_daemon", envTestDaemonInfo+"="+infoPath)
	cfg.timeout = 150 * time.Millisecond

	var out bytes.Buffer
	started := time.Now()
	code := launchHelperDaemon(cfg, &out)
	elapsed := time.Since(started)

	if code != 1 {
		t.Fatalf("exit code = %d, want 1; output = %q", code, out.String())
	}
	if !strings.Contains(out.String(), "timed out") {
		t.Fatalf("output %q missing timeout message", out.String())
	}
	if elapsed > 2*time.Second {
		t.Fatalf("timeout took %v, expected ~150ms", elapsed)
	}

	// Wait briefly for the daemon info file if startup was still writing it.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(infoPath); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	pid, _ := readDaemonPIDAndSID(t, infoPath)
	cleanupProcess(t, pid)

	// Confirm the slow daemon survived both the timeout and its late report write
	// to the closed pipe.
	time.Sleep(350 * time.Millisecond)
	if err := unix.Kill(pid, 0); err != nil {
		t.Fatalf("slow daemon pid %d did not remain running after launcher timeout: %v", pid, err)
	}
}
