package vpn

import (
	"time"

	"proton_vpn_tui/internal/api"
)

func NextCertRefresh(now time.Time, cert api.Certificate) time.Duration {
	if cert.RefreshTime.IsZero() || !cert.RefreshTime.After(now) {
		return 0
	}
	return cert.RefreshTime.Sub(now)
}
