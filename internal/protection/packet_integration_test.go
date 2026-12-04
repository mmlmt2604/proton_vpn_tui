package protection

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPacketsInIsolatedNamespace(t *testing.T) {
	if os.Getenv("PVPN_PROTECTION_ISOLATED_CONTAINER") != "1" {
		t.Skip("requires scripts/protection-smoke.sh")
	}
	if runtime.GOOS != "linux" {
		t.Fatal("packet test requires Linux")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("refusing packet test outside Docker")
	}
	command := func(args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	command("link", "add", "pvpn-egress", "type", "veth", "peer", "name", "pvpn-peer")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "pvpn-egress").Run() })
	command("link", "set", "pvpn-egress", "up")
	command("link", "set", "pvpn-peer", "up")
	command("addr", "add", "198.18.0.1/24", "dev", "pvpn-egress")
	command("-6", "addr", "add", "2001:db8:9::1/64", "dev", "pvpn-egress", "nodad")
	peer, err := net.InterfaceByName("pvpn-peer")
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"198.18.0.2", "2001:db8:9::2"} {
		command("neigh", "replace", address, "lladdr", peer.HardwareAddr.String(), "nud", "permanent", "dev", "pvpn-egress")
	}
	ctx := context.Background()
	m, _ := testManager(t)
	m.Runner = runNFT
	t.Cleanup(func() {
		if err := m.Disable(ctx); err != nil {
			t.Error(err)
		}
	})
	for _, address := range []string{"198.18.0.2", "2001:db8:9::2"} {
		t.Run(address, func(t *testing.T) {
			if err := m.Disable(ctx); err != nil {
				t.Fatal(err)
			}
			assertCapturedUDP(t, address, 43123, true)
			if err := m.Enable(ctx); err != nil {
				t.Fatal(err)
			}
			assertCapturedUDP(t, address, 43123, false)
			if err := m.SetEndpoint(ctx, net.JoinHostPort(address, "43123"), 51823); err != nil {
				t.Fatal(err)
			}
			assertCapturedUDP(t, address, 43123, false)
			assertCapturedUDP(t, address, 43123, false, 51824)
			assertCapturedUDP(t, address, 43123, true, 51823)
			assertCapturedUDP(t, address, 43124, false, 51823)
			if err := m.Block(ctx); err != nil {
				t.Fatal(err)
			}
			assertCapturedUDP(t, address, 43123, false)
			if err := m.Disable(ctx); err != nil {
				t.Fatal(err)
			}
			assertCapturedUDP(t, address, 43123, true)
		})
	}
}

func assertCapturedUDP(t *testing.T, address string, port int, want bool, marks ...uint32) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "tcpdump", "-Z", "root", "--immediate-mode", "-l", "-n", "-i", "pvpn-egress", "-Q", "out", "-c", "1", fmt.Sprintf("udp and dst host %s and dst port %d", address, port))
	var packets bytes.Buffer
	cmd.Stdout = &packets
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make(chan string, 1)
	go func() {
		var diagnostics strings.Builder
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			if strings.Contains(scanner.Text(), "listening on") {
				ready <- ""
				return
			}
			diagnostics.WriteString(scanner.Text() + "\n")
		}
		ready <- "capture stopped before readiness: " + diagnostics.String()
	}()
	select {
	case failure := <-ready:
		if failure != "" {
			_ = cmd.Wait()
			t.Fatal(failure)
		}
	case <-ctx.Done():
		_ = cmd.Wait()
		t.Fatal("packet capture did not start")
	}
	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP(address), Port: port})
	if err != nil {
		cancel()
		_ = cmd.Wait()
		t.Fatal(err)
	}
	if len(marks) != 0 {
		raw, err := conn.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var markErr error
		// Linux SO_MARK. This test runs only in the isolated Linux namespace.
		if err := raw.Control(func(fd uintptr) { markErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, 36, int(marks[0])) }); err != nil {
			t.Fatal(err)
		}
		if markErr != nil {
			t.Fatal(markErr)
		}
	}
	_, writeErr := conn.Write([]byte("pvpn isolated probe"))
	_ = conn.Close()
	waitErr := cmd.Wait()
	seen := packets.Len() > 0
	if seen != want {
		t.Fatalf("capture %s:%d: observed=%v want=%v send=%v capture=%v output=%q", address, port, seen, want, writeErr, waitErr, packets.String())
	}
	if want && (waitErr != nil || writeErr != nil) {
		t.Fatalf("baseline/allowed packet failed: send=%v capture=%v", writeErr, waitErr)
	}
	if !want && ctx.Err() == nil {
		t.Fatalf("capture ended without a timeout or packet: %v", waitErr)
	}
}
