package vpn

import (
	"testing"
	"time"

	"proton_vpn_tui/internal/api"
)

func TestNextCertRefresh(t *testing.T) {
	now := time.Unix(10, 0)
	cert := api.Certificate{RefreshTime: now.Add(time.Hour)}
	if got := NextCertRefresh(now, cert); got != time.Hour {
		t.Fatalf("got %v", got)
	}
}
