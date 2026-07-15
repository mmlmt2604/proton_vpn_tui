package platform

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestOpenBrowserUsesShellFreePlatformCommand(t *testing.T) {
	const downloadsURL = "https://account.protonvpn.com/downloads"
	tests := []struct {
		name string
		env  Env
		want []string
	}{
		{
			name: "WSL2 uses cmd start",
			env:  Env{Kind: EnvWSL2},
			want: []string{"cmd.exe", "/C", "start", "", downloadsURL},
		},
		{
			name: "Linux uses xdg-open",
			env:  Env{Kind: EnvLinux},
			want: []string{"xdg-open", downloadsURL},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			run := func(name string, args ...string) error {
				got = append([]string{name}, args...)
				return nil
			}

			if err := OpenBrowser(tt.env, downloadsURL, run); err != nil {
				t.Fatalf("OpenBrowser() error = %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("browser command = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestOpenBrowserPreservesRunnerErrorWithSafeContext(t *testing.T) {
	const sensitiveURL = "https://example.invalid/download?token=secret-token"
	wantErr := errors.New("runner failed")

	err := OpenBrowser(Env{Kind: EnvWSL2}, sensitiveURL, func(string, ...string) error {
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("OpenBrowser() error = %v, want error wrapping %v", err, wantErr)
	}
	if !strings.Contains(err.Error(), "cmd.exe") {
		t.Fatalf("OpenBrowser() error = %q, want command context", err)
	}
	for _, forbidden := range []string{sensitiveURL, "secret-token"} {
		if strings.Contains(err.Error(), forbidden) {
			t.Fatalf("OpenBrowser() error leaked URL: %v", err)
		}
	}
}
