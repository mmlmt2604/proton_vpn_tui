package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"proton_vpn_tui/internal/api"
	"proton_vpn_tui/internal/platform"
	"proton_vpn_tui/internal/profile"
	"proton_vpn_tui/internal/store"
	"proton_vpn_tui/internal/tui"
	"proton_vpn_tui/internal/vpn"
)

func TestDoctorPrintsUnsupportedWSL1(t *testing.T) {
	var out bytes.Buffer
	code := run([]string{"pvpn", "doctor", "--test-wsl1"}, &out)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(out.String(), "WSL1 is not supported") {
		t.Fatalf("output %q does not contain WSL1 unsupported message", out.String())
	}
}

func TestProfileDirectoryIsBelowExistingConfigDirectory(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	want := filepath.Join(store.DefaultDir(), "profiles")
	if got := profileStoreDir(); got != want {
		t.Fatalf("profileStoreDir() = %q, want %q", got, want)
	}
}

func TestRunServersStopsWhenVPNAccountCannotBeLoaded(t *testing.T) {
	t.Setenv("PVPN_SECRET_STORE", "file")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := store.Open().SaveSession(api.Session{AccessToken: "token"}); err != nil {
		t.Fatal(err)
	}

	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.URL.Path != api.PathVPN {
			t.Errorf("unexpected API request %s", r.URL.Path)
		}
		http.Error(w, "account unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	var out bytes.Buffer
	code := runServers([]string{"--base-url", server.URL}, &out)

	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(out.String(), "load VPN account") {
		t.Fatalf("output %q does not identify account loading", out.String())
	}
	if len(paths) != 1 || paths[0] != api.PathVPN {
		t.Fatalf("API paths = %v, want only %q", paths, api.PathVPN)
	}
}

type fakeBootstrapHelper struct {
	closed bool
	err    error
}

type blockingTUIExitModel struct {
	release <-chan struct{}
}

func (m blockingTUIExitModel) NeedsDisconnectOnExit() bool { return true }

func (m blockingTUIExitModel) DisconnectOnExit(context.Context) error {
	<-m.release
	return nil
}

func (h *fakeBootstrapHelper) Close() error {
	h.closed = true
	return h.err
}

func TestEnsureTUIHelperUsesExistingHelperWithoutPermissionPrompt(t *testing.T) {
	existing := &fakeBootstrapHelper{}
	ensureCalled := false
	var out bytes.Buffer

	err := ensureTUIHelper(context.Background(), &out, helperPreflightOps{
		Dial: func(context.Context) (bootstrapHelper, error) {
			return existing, nil
		},
		Ensure: func(context.Context) (bootstrapHelper, error) {
			ensureCalled = true
			return nil, errors.New("unexpected ensure")
		},
	})

	if err != nil {
		t.Fatal(err)
	}
	if !existing.closed {
		t.Fatal("existing helper bootstrap client was not closed")
	}
	if ensureCalled {
		t.Fatal("Ensure called while helper was already available")
	}
	if out.Len() != 0 {
		t.Fatalf("unexpected startup output %q", out.String())
	}
}

func TestEnsureTUIHelperStartsMissingHelperInteractively(t *testing.T) {
	started := &fakeBootstrapHelper{}
	var out bytes.Buffer

	err := ensureTUIHelper(context.Background(), &out, helperPreflightOps{
		Dial: func(context.Context) (bootstrapHelper, error) {
			return nil, errors.New("helper missing")
		},
		Ensure: func(context.Context) (bootstrapHelper, error) {
			return started, nil
		},
	})

	if err != nil {
		t.Fatal(err)
	}
	if !started.closed {
		t.Fatal("started helper bootstrap client was not closed")
	}
	if !strings.Contains(out.String(), "administrator permission") {
		t.Fatalf("permission explanation missing from %q", out.String())
	}
}

func TestEnsureTUIHelperReturnsEnsureFailure(t *testing.T) {
	wantErr := errors.New("sudo cancelled")
	var out bytes.Buffer

	err := ensureTUIHelper(context.Background(), &out, helperPreflightOps{
		Dial: func(context.Context) (bootstrapHelper, error) {
			return nil, errors.New("helper missing")
		},
		Ensure: func(context.Context) (bootstrapHelper, error) {
			return nil, wantErr
		},
	})

	if !errors.Is(err, wantErr) || !strings.Contains(err.Error(), "start privileged helper") {
		t.Fatalf("error = %v, want wrapped startup failure", err)
	}
	if !strings.Contains(out.String(), "administrator permission") {
		t.Fatalf("permission explanation missing from %q", out.String())
	}
}

func TestEnsureTUIHelperReturnsBootstrapCloseFailure(t *testing.T) {
	wantErr := errors.New("detach failed")
	client := &fakeBootstrapHelper{err: wantErr}

	err := ensureTUIHelper(context.Background(), &bytes.Buffer{}, helperPreflightOps{
		Dial: func(context.Context) (bootstrapHelper, error) { return client, nil },
		Ensure: func(context.Context) (bootstrapHelper, error) {
			return nil, errors.New("unexpected ensure")
		},
	})

	if !errors.Is(err, wantErr) || !strings.Contains(err.Error(), "verify privileged helper") {
		t.Fatalf("error = %v, want wrapped verification failure", err)
	}
	if !client.closed {
		t.Fatal("bootstrap client Close was not called")
	}
}

func supportedTestEnv() platform.Env {
	return platform.Env{Kind: platform.EnvLinux, KernelWG: true, ResolvMode: platform.ResolvPlainFile}
}

func TestRunTuiRunsPreflightBeforeProgram(t *testing.T) {
	var calls []string
	runtime := tuiRuntime{
		Detect: func() (platform.Env, error) {
			calls = append(calls, "detect")
			return supportedTestEnv(), nil
		},
		Preflight: func(context.Context, io.Writer) error {
			calls = append(calls, "preflight")
			return nil
		},
		Run: func(tui.Deps) error {
			calls = append(calls, "run")
			return nil
		},
	}

	if code := runTuiWithRuntime(nil, &bytes.Buffer{}, runtime); code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if got := strings.Join(calls, ","); got != "detect,preflight,run" {
		t.Fatalf("calls = %q, want detect,preflight,run", got)
	}
}

func TestTUILoadServersStopsWhenVPNAccountCannotBeLoaded(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.URL.Path != api.PathVPN {
			t.Errorf("unexpected API request %s", r.URL.Path)
		}
		http.Error(w, "account unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	var deps tui.Deps
	runtime := tuiRuntime{
		Detect:    func() (platform.Env, error) { return supportedTestEnv(), nil },
		Preflight: func(context.Context, io.Writer) error { return nil },
		Run: func(got tui.Deps) error {
			deps = got
			return nil
		},
	}
	if code := runTuiWithRuntime([]string{"--base-url", server.URL}, &bytes.Buffer{}, runtime); code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}

	_, _, err := deps.LoadServers(context.Background())
	if err == nil || !strings.Contains(err.Error(), "load VPN account") {
		t.Fatalf("error = %v, want contextual account error", err)
	}
	if len(paths) != 1 || paths[0] != api.PathVPN {
		t.Fatalf("API paths = %v, want only %q", paths, api.PathVPN)
	}
}

func TestRunTuiPreflightFailurePreventsProgram(t *testing.T) {
	wantErr := errors.New("sudo cancelled")
	runCalled := false
	var out bytes.Buffer
	runtime := tuiRuntime{
		Detect: func() (platform.Env, error) { return supportedTestEnv(), nil },
		Preflight: func(context.Context, io.Writer) error {
			return wantErr
		},
		Run: func(tui.Deps) error {
			runCalled = true
			return nil
		},
	}

	if code := runTuiWithRuntime(nil, &out, runtime); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if runCalled {
		t.Fatal("TUI program ran after helper preflight failed")
	}
	if !strings.Contains(out.String(), wantErr.Error()) {
		t.Fatalf("output %q does not contain %q", out.String(), wantErr)
	}
}

func TestRunTuiUnsupportedPreventsPreflightAndProgram(t *testing.T) {
	preflightCalled := false
	runCalled := false
	var out bytes.Buffer
	runtime := tuiRuntime{
		Detect: func() (platform.Env, error) {
			return platform.Env{Kind: platform.EnvWSL1}, nil
		},
		Preflight: func(context.Context, io.Writer) error {
			preflightCalled = true
			return nil
		},
		Run: func(tui.Deps) error {
			runCalled = true
			return nil
		},
	}

	if code := runTuiWithRuntime(nil, &out, runtime); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if preflightCalled || runCalled {
		t.Fatalf("unsupported startup continued: preflight=%v run=%v", preflightCalled, runCalled)
	}
	if !strings.Contains(out.String(), "WSL1 is not supported") {
		t.Fatalf("unexpected output %q", out.String())
	}
}

func TestRunTuiAlwaysUsesHelperPreflight(t *testing.T) {
	var calls []string
	runtime := tuiRuntime{
		Detect: func() (platform.Env, error) {
			calls = append(calls, "detect")
			return supportedTestEnv(), nil
		},
		Preflight: func(context.Context, io.Writer) error {
			calls = append(calls, "preflight")
			return nil
		},
		Run: func(tui.Deps) error {
			calls = append(calls, "run")
			return nil
		},
	}

	if code := runTuiWithRuntime(nil, &bytes.Buffer{}, runtime); code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if got := strings.Join(calls, ","); got != "detect,preflight,run" {
		t.Fatalf("calls = %q, want detect,preflight,run", got)
	}
}

func TestCleanupTUIOnExitIsBounded(t *testing.T) {
	release := make(chan struct{})

	started := time.Now()
	cleanupTUIOnExit(blockingTUIExitModel{release: release}, 10*time.Millisecond)
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("cleanup took %s; expected bounded return", elapsed)
	}
	close(release)
}

func TestProfileAndAPIConnectorsUseSharedBringUp(t *testing.T) {
	ctx := context.Background()
	wantAPIConfig := vpn.WireGuardConfig{ServerName: "NL#42", Endpoint: "api.example:51820"}
	wantProfileConfig := vpn.WireGuardConfig{ServerName: "source-name", Endpoint: "profile.example:51820"}
	var builtTarget string
	var broughtUp []vpn.WireGuardConfig

	connectAPI, connectProfile := newConnectors(
		func(_ context.Context, target string) (vpn.WireGuardConfig, error) {
			builtTarget = target
			return wantAPIConfig, nil
		},
		func(_ context.Context, cfg vpn.WireGuardConfig) (vpn.ConnectionStatus, error) {
			broughtUp = append(broughtUp, cfg)
			return vpn.ConnectionStatus{State: vpn.StateConnected, Server: cfg.ServerName}, nil
		},
	)

	apiStatus, err := connectAPI(ctx, api.LogicalServer{Name: "NL#42"})
	if err != nil {
		t.Fatal(err)
	}
	if builtTarget != "NL#42" {
		t.Fatalf("API config target = %q, want NL#42", builtTarget)
	}
	if apiStatus.Server != "NL#42" {
		t.Fatalf("API status server = %q, want NL#42", apiStatus.Server)
	}

	profileStatus, err := connectProfile(ctx, profile.Profile{
		Name:   "saved-profile-name",
		Config: wantProfileConfig,
	})
	if err != nil {
		t.Fatal(err)
	}
	if profileStatus.Server != "saved-profile-name" {
		t.Fatalf("profile status server = %q, want saved-profile-name", profileStatus.Server)
	}
	if len(broughtUp) != 2 {
		t.Fatalf("bringUp calls = %d, want 2", len(broughtUp))
	}
	if got := broughtUp[0]; !reflect.DeepEqual(got, wantAPIConfig) {
		t.Fatalf("API bringUp config = %#v, want %#v", got, wantAPIConfig)
	}
	if got := broughtUp[1]; got.ServerName != "saved-profile-name" || got.Endpoint != wantProfileConfig.Endpoint {
		t.Fatalf("profile bringUp config = %#v, want saved name and original endpoint", got)
	}
}

func TestBringUpSwitchesConnectedTunnelBeforeStartingReplacement(t *testing.T) {
	ctx := context.Background()
	wantConfig := vpn.WireGuardConfig{ServerName: "replacement"}
	var calls []string
	statusCalls := 0
	ops := tunnelOps{
		status: func(context.Context) (vpn.ConnectionStatus, error) {
			calls = append(calls, "status")
			statusCalls++
			if statusCalls == 1 {
				return vpn.ConnectionStatus{State: vpn.StateConnected, Server: "current"}, nil
			}
			return vpn.ConnectionStatus{State: vpn.StateConnected, Server: "replacement"}, nil
		},
		down: func(context.Context) error {
			calls = append(calls, "down")
			return nil
		},
		up: func(_ context.Context, got vpn.WireGuardConfig) error {
			calls = append(calls, "up")
			if !reflect.DeepEqual(got, wantConfig) {
				t.Fatalf("Up config = %#v, want %#v", got, wantConfig)
			}
			return nil
		},
	}

	got, err := bringUpTunnel(ctx, wantConfig, ops)
	if err != nil {
		t.Fatal(err)
	}
	if got.Server != "replacement" {
		t.Fatalf("status server = %q, want replacement", got.Server)
	}
	if gotCalls := strings.Join(calls, ","); gotCalls != "status,down,up,status" {
		t.Fatalf("calls = %q, want status,down,up,status", gotCalls)
	}
}

func TestBringUpStopsWhenSwitchDownFails(t *testing.T) {
	wantErr := errors.New("down failed")
	upCalled := false
	ops := tunnelOps{
		status: func(context.Context) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{State: vpn.StateConnected}, nil
		},
		down: func(context.Context) error { return wantErr },
		up: func(context.Context, vpn.WireGuardConfig) error {
			upCalled = true
			return nil
		},
	}

	if _, err := bringUpTunnel(context.Background(), vpn.WireGuardConfig{}, ops); !errors.Is(err, wantErr) {
		t.Fatalf("bringUpTunnel error = %v, want %v", err, wantErr)
	}
	if upCalled {
		t.Fatal("Up called after Down failed")
	}
}

func TestBringUpInitialStatusErrorIsFatalBeforeMutation(t *testing.T) {
	wantErr := errors.New("status failed")
	downCalled := false
	upCalled := false
	ops := tunnelOps{
		status: func(context.Context) (vpn.ConnectionStatus, error) {
			return vpn.ConnectionStatus{}, wantErr
		},
		down: func(context.Context) error {
			downCalled = true
			return nil
		},
		up: func(context.Context, vpn.WireGuardConfig) error {
			upCalled = true
			return nil
		},
	}

	if _, err := bringUpTunnel(context.Background(), vpn.WireGuardConfig{}, ops); !errors.Is(err, wantErr) {
		t.Fatalf("bringUpTunnel error = %v, want %v", err, wantErr)
	}
	if downCalled || upCalled {
		t.Fatalf("mutation after status failure: Down=%v Up=%v", downCalled, upCalled)
	}
}

func TestBringUpCleansEveryNonDisconnectedStateBeforeUp(t *testing.T) {
	for _, state := range []vpn.ConnState{
		vpn.StateConnecting,
		vpn.StateConnected,
		vpn.StateDisconnecting,
		vpn.StateError,
	} {
		t.Run(fmt.Sprintf("state-%d", state), func(t *testing.T) {
			var calls []string
			statusCalls := 0
			ops := tunnelOps{
				status: func(context.Context) (vpn.ConnectionStatus, error) {
					calls = append(calls, "status")
					statusCalls++
					if statusCalls == 1 {
						return vpn.ConnectionStatus{State: state}, nil
					}
					return vpn.ConnectionStatus{State: vpn.StateConnected}, nil
				},
				down: func(context.Context) error {
					calls = append(calls, "down")
					return nil
				},
				up: func(context.Context, vpn.WireGuardConfig) error {
					calls = append(calls, "up")
					return nil
				},
			}

			if _, err := bringUpTunnel(context.Background(), vpn.WireGuardConfig{}, ops); err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(calls, ","); got != "status,down,up,status" {
				t.Fatalf("calls = %q, want status,down,up,status", got)
			}
		})
	}
}

func TestBringUpUpErrorRollsBackAndJoinsRollbackFailure(t *testing.T) {
	upErr := errors.New("up failed")
	downErr := errors.New("rollback failed")
	var calls []string
	ops := tunnelOps{
		status: func(context.Context) (vpn.ConnectionStatus, error) {
			calls = append(calls, "status")
			return vpn.ConnectionStatus{State: vpn.StateDisconnected}, nil
		},
		down: func(context.Context) error {
			calls = append(calls, "down")
			return downErr
		},
		up: func(context.Context, vpn.WireGuardConfig) error {
			calls = append(calls, "up")
			return upErr
		},
	}

	_, err := bringUpTunnel(context.Background(), vpn.WireGuardConfig{}, ops)
	if !errors.Is(err, upErr) || !errors.Is(err, downErr) {
		t.Fatalf("bringUpTunnel error = %v, want joined up and rollback errors", err)
	}
	if got := strings.Join(calls, ","); got != "status,up,down" {
		t.Fatalf("calls = %q, want status,up,down", got)
	}
}

func TestBringUpFinalStatusErrorRollsBack(t *testing.T) {
	wantErr := errors.New("final status failed")
	statusCalls := 0
	downCalled := false
	ops := tunnelOps{
		status: func(context.Context) (vpn.ConnectionStatus, error) {
			statusCalls++
			if statusCalls == 1 {
				return vpn.ConnectionStatus{State: vpn.StateDisconnected}, nil
			}
			return vpn.ConnectionStatus{}, wantErr
		},
		down: func(context.Context) error {
			downCalled = true
			return nil
		},
		up: func(context.Context, vpn.WireGuardConfig) error { return nil },
	}

	if _, err := bringUpTunnel(context.Background(), vpn.WireGuardConfig{}, ops); !errors.Is(err, wantErr) {
		t.Fatalf("bringUpTunnel error = %v, want %v", err, wantErr)
	}
	if !downCalled {
		t.Fatal("Down not called after final Status failed")
	}
}

func TestBringUpFinalNonConnectedStatusRollsBack(t *testing.T) {
	statusCalls := 0
	downCalled := false
	ops := tunnelOps{
		status: func(context.Context) (vpn.ConnectionStatus, error) {
			statusCalls++
			if statusCalls == 1 {
				return vpn.ConnectionStatus{State: vpn.StateDisconnected}, nil
			}
			return vpn.ConnectionStatus{State: vpn.StateError, Err: "backend uncertain"}, nil
		},
		down: func(context.Context) error {
			downCalled = true
			return nil
		},
		up: func(context.Context, vpn.WireGuardConfig) error { return nil },
	}

	if _, err := bringUpTunnel(context.Background(), vpn.WireGuardConfig{}, ops); err == nil {
		t.Fatal("expected error for non-connected final status")
	}
	if !downCalled {
		t.Fatal("Down not called after final non-connected status")
	}
}

func TestBringUpOwnedTunnelClosesAccordingToMutationOutcome(t *testing.T) {
	statusErr := errors.New("initial status failed")
	upErr := errors.New("up failed")
	rollbackErr := errors.New("rollback failed")
	tests := []struct {
		name      string
		tunnel    *fakeOwnedTunnel
		wantClose bool
		wantAbort bool
		wantErr   error
	}{
		{
			name: "success detaches",
			tunnel: &fakeOwnedTunnel{statuses: []tunnelStatusResult{
				{status: vpn.ConnectionStatus{State: vpn.StateDisconnected}},
				{status: vpn.ConnectionStatus{State: vpn.StateConnected}},
			}},
			wantClose: true,
		},
		{
			name: "failure before mutation detaches",
			tunnel: &fakeOwnedTunnel{statuses: []tunnelStatusResult{
				{err: statusErr},
			}},
			wantClose: true,
			wantErr:   statusErr,
		},
		{
			name: "uncertain mutation aborts",
			tunnel: &fakeOwnedTunnel{
				statuses: []tunnelStatusResult{{status: vpn.ConnectionStatus{State: vpn.StateDisconnected}}},
				upErr:    upErr,
				downErr:  rollbackErr,
			},
			wantAbort: true,
			wantErr:   rollbackErr,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := bringUpOwnedTunnel(context.Background(), vpn.WireGuardConfig{}, tt.tunnel)
			if tt.wantErr == nil && err != nil {
				t.Fatal(err)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
			if tt.tunnel.closed != tt.wantClose || tt.tunnel.aborted != tt.wantAbort {
				t.Fatalf("Close/Abort = %v/%v, want %v/%v", tt.tunnel.closed, tt.tunnel.aborted, tt.wantClose, tt.wantAbort)
			}
		})
	}
}

func TestStatusOwnedTunnelClosesAndJoinsOperationAndFinalizationErrors(t *testing.T) {
	statusErr := errors.New("status failed")
	closeErr := errors.New("detach failed")
	tunnel := &fakeOwnedTunnel{
		statuses: []tunnelStatusResult{{err: statusErr}},
		closeErr: closeErr,
	}

	_, err := statusOwnedTunnel(context.Background(), tunnel)
	if !errors.Is(err, statusErr) || !errors.Is(err, closeErr) {
		t.Fatalf("statusOwnedTunnel error = %v, want joined status and close errors", err)
	}
	if !tunnel.closed || tunnel.aborted {
		t.Fatalf("Close/Abort = %v/%v, want true/false", tunnel.closed, tunnel.aborted)
	}
}

func TestDisconnectOwnedTunnelFinalizesByMutationOutcome(t *testing.T) {
	downErr := errors.New("down failed")
	closeErr := errors.New("detach failed")
	abortErr := errors.New("abort failed")
	tests := []struct {
		name      string
		tunnel    *fakeOwnedTunnel
		wantClose bool
		wantAbort bool
		wantErrs  []error
	}{
		{
			name:      "successful down propagates close error",
			tunnel:    &fakeOwnedTunnel{closeErr: closeErr},
			wantClose: true,
			wantErrs:  []error{closeErr},
		},
		{
			name:      "failed down aborts and joins abort error",
			tunnel:    &fakeOwnedTunnel{downErr: downErr, abortErr: abortErr},
			wantAbort: true,
			wantErrs:  []error{downErr, abortErr},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := disconnectOwnedTunnel(context.Background(), tt.tunnel)
			for _, wantErr := range tt.wantErrs {
				if !errors.Is(err, wantErr) {
					t.Fatalf("disconnectOwnedTunnel error = %v, want %v", err, wantErr)
				}
			}
			if tt.tunnel.closed != tt.wantClose || tt.tunnel.aborted != tt.wantAbort {
				t.Fatalf("Close/Abort = %v/%v, want %v/%v", tt.tunnel.closed, tt.tunnel.aborted, tt.wantClose, tt.wantAbort)
			}
		})
	}
}

func TestProfileBrowserOpenerUsesDetectedEnvironmentWithoutShell(t *testing.T) {
	var gotName string
	var gotArgs []string
	opener := newBrowserOpener(platform.Env{Kind: platform.EnvLinux}, func(name string, args ...string) error {
		gotName = name
		gotArgs = append([]string(nil), args...)
		return nil
	})

	const url = "https://account.protonvpn.com/downloads"
	if err := opener(context.Background(), url); err != nil {
		t.Fatal(err)
	}
	if gotName != "xdg-open" || len(gotArgs) != 1 || gotArgs[0] != url {
		t.Fatalf("browser command = %q %q, want xdg-open %q", gotName, gotArgs, url)
	}
}

type tunnelStatusResult struct {
	status vpn.ConnectionStatus
	err    error
}

type fakeOwnedTunnel struct {
	statuses []tunnelStatusResult
	upErr    error
	downErr  error
	closeErr error
	abortErr error
	closed   bool
	aborted  bool
}

func (f *fakeOwnedTunnel) Status(context.Context) (vpn.ConnectionStatus, error) {
	result := f.statuses[0]
	f.statuses = f.statuses[1:]
	return result.status, result.err
}

func (f *fakeOwnedTunnel) Down(context.Context) error { return f.downErr }
func (f *fakeOwnedTunnel) Up(context.Context, vpn.WireGuardConfig) error {
	return f.upErr
}
func (f *fakeOwnedTunnel) Close() error {
	f.closed = true
	return f.closeErr
}
func (f *fakeOwnedTunnel) Abort() error {
	f.aborted = true
	return f.abortErr
}
