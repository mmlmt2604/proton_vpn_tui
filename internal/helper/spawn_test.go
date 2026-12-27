package helper

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

const envTestSpawnExit = "PVPN_TEST_SPAWN_EXIT_CODE"

// TestHelperSpawnChild is a re-executed helper command for Ensure unit tests.
func TestHelperSpawnChild(t *testing.T) {
	raw := os.Getenv(envTestSpawnExit)
	if raw == "" {
		return
	}
	code, err := strconv.Atoi(raw)
	if err != nil {
		os.Exit(99)
	}
	os.Exit(code)
}

func spawnExitCmd(code int) func() (*exec.Cmd, error) {
	return func() (*exec.Cmd, error) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSpawnChild$")
		cmd.Env = append(os.Environ(), envTestSpawnExit+"="+strconv.Itoa(code))
		return cmd, nil
	}
}

func TestHelperCommand_RootStillUsesSharedHelperProcess(t *testing.T) {
	t.Setenv("PVPN_HELPER_SOCKET", "/tmp/pvpn-test.sock")
	got := helperCommand("/usr/bin/pvpn", 0, 0).Args
	want := []string{"/usr/bin/pvpn", "helper", "--socket", "/tmp/pvpn-test.sock", "--allowed-uid", "0"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("root helper command = %q, want %q", got, want)
	}
}

func TestHelperCommand_NonRootUsesSudoForSameHelper(t *testing.T) {
	t.Setenv("PVPN_HELPER_SOCKET", "/tmp/pvpn-test.sock")
	got := helperCommand("/usr/bin/pvpn", 1000, 1000).Args
	want := []string{"sudo", "/usr/bin/pvpn", "helper", "--socket", "/tmp/pvpn-test.sock", "--allowed-uid", "1000"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("user helper command = %q, want %q", got, want)
	}
}

func TestEnsure_FailedCommandReturnsStartupError(t *testing.T) {
	dialCalls := 0
	_, err := ensureWith(context.Background(), ensureOps{
		dial: func(context.Context) (*HelperClient, error) {
			dialCalls++
			return nil, errors.New("socket unavailable")
		},
		newCmd:       spawnExitCmd(1),
		dialTimeout:  time.Second,
		dialInterval: 10 * time.Millisecond,
	})

	if err == nil || !strings.Contains(err.Error(), "privileged helper exited before startup") {
		t.Fatalf("error = %v, want privileged helper exited before startup", err)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("error = %v, want wrapped *exec.ExitError", err)
	}
	if dialCalls != 1 {
		t.Fatalf("dialCalls = %d, want 1 (initial check only, no post-failure retries)", dialCalls)
	}
}

func shortTempSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "pvpn-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "h.sock")
}

func TestEnsure_SocketAppearsLateRetriesUntilReady(t *testing.T) {
	sockPath := shortTempSocketPath(t)
	t.Setenv("PVPN_HELPER_SOCKET", sockPath)

	listenErrCh := make(chan error, 1)
	lnCh := make(chan net.Listener, 1)
	go func() {
		time.Sleep(120 * time.Millisecond)
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			listenErrCh <- err
			return
		}
		lnCh <- ln
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		select {
		case ln := <-lnCh:
			_ = ln.Close()
		default:
		}
	})

	client, err := ensureWith(context.Background(), ensureOps{
		dial:         Dial,
		newCmd:       spawnExitCmd(0),
		dialTimeout:  2 * time.Second,
		dialInterval: 20 * time.Millisecond,
	})
	select {
	case listenErr := <-listenErrCh:
		t.Fatalf("late listener failed: %v", listenErr)
	default:
	}
	if err != nil {
		t.Fatalf("ensureWith failed: %v", err)
	}
	_ = client.Close()
}

func TestEnsure_TimesOutWhenSocketNeverAppears(t *testing.T) {
	t.Setenv("PVPN_HELPER_SOCKET", filepath.Join(t.TempDir(), "missing.sock"))

	started := time.Now()
	_, err := ensureWith(context.Background(), ensureOps{
		dial:         Dial,
		newCmd:       spawnExitCmd(0),
		dialTimeout:  120 * time.Millisecond,
		dialInterval: 20 * time.Millisecond,
	})
	if err == nil || !strings.Contains(err.Error(), "helper did not come up") {
		t.Fatalf("error = %v, want helper did not come up", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("timeout took %v, expected bounded retry", elapsed)
	}
}

func TestEnsure_SkipsLauncherWhenHelperAlreadyRunning(t *testing.T) {
	sockPath := shortTempSocketPath(t)
	t.Setenv("PVPN_HELPER_SOCKET", sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if conn, err := ln.Accept(); err == nil {
			_ = conn.Close()
		}
	}()

	cmdCalled := false
	client, err := ensureWith(context.Background(), ensureOps{
		dial: Dial,
		newCmd: func() (*exec.Cmd, error) {
			cmdCalled = true
			return nil, errors.New("unexpected launcher start")
		},
		dialTimeout:  time.Second,
		dialInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("ensureWith failed: %v", err)
	}
	_ = client.Close()
	if cmdCalled {
		t.Fatal("launcher started while helper socket was already listening")
	}
}
