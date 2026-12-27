//go:build linux

package netcfg

// NewPlatformKillSwitch returns the native Linux nftables kill switch.
func NewPlatformKillSwitch() KillSwitch {
	return NewNFTKillSwitch()
}
