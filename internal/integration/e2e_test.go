//go:build integration

package integration

import (
	"os"
	"testing"
)

func TestE2ERequiresExplicitEnv(t *testing.T) {
	if os.Getenv("PROTON_VPN_TUI_E2E") != "1" {
		t.Skip("set PROTON_VPN_TUI_E2E=1 with root on Linux and a real Proton account")
	}
}
