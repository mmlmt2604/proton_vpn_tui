package profile

import (
	"time"

	"proton_vpn_tui/internal/vpn"
)

const MaxConfigSize = 64 << 10

type Profile struct {
	Name       string              `json:"name"`
	ImportedAt time.Time           `json:"imported_at"`
	Config     vpn.WireGuardConfig `json:"config"`
}
