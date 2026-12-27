//go:build !linux

package netcfg

import "fmt"

type unsupportedKillSwitch struct{}

func (unsupportedKillSwitch) Available() error {
	return fmt.Errorf("%w: strict kill switch is only supported on native Linux", ErrKillSwitchUnavailable)
}

func (u unsupportedKillSwitch) Apply(KillSwitchPolicy) error { return u.Available() }

func (u unsupportedKillSwitch) Inspect() (KillSwitchInspection, error) {
	return KillSwitchInspection{}, u.Available()
}

func (u unsupportedKillSwitch) Remove(string) error { return u.Available() }

// NewPlatformKillSwitch returns an unavailable kill switch on non-Linux hosts.
func NewPlatformKillSwitch() KillSwitch {
	return unsupportedKillSwitch{}
}
