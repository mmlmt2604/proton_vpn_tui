package helper

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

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

func TestWaitForHelperReturnsChildExitImmediately(t *testing.T) {
	wantErr := errors.New("sudo authentication failed")
	exited := make(chan error, 1)
	exited <- wantErr
	started := time.Now()

	_, err := waitForHelper(
		context.Background(),
		time.Now().Add(time.Hour),
		exited,
		func(context.Context) (*HelperClient, error) {
			return nil, errors.New("socket unavailable")
		},
	)

	if !errors.Is(err, wantErr) || !strings.Contains(err.Error(), "privileged helper exited before startup") {
		t.Fatalf("error = %v, want wrapped child-exit failure", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("child exit took %v to return", elapsed)
	}
}
