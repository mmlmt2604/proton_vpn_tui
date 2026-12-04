package vpn

import (
	"context"
	"errors"

	"proton_vpn_tui/internal/protection"
)

// SetProtection changes requested firewall protection independently of the tunnel.
func (e *Engine) SetProtection(ctx context.Context, enabled bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.protection == nil {
		return errors.New("persistent protection is unavailable")
	}
	if !enabled {
		return e.protection.Disable(ctx)
	}
	if e.state.State == StateConnected {
		if e.recovery.FwMark <= 0 || uint64(e.recovery.FwMark) > uint64(^uint32(0)) {
			return errors.New("cannot enable protection without the active tunnel's WireGuard fwmark; reconnect first")
		}
		if err := protection.ValidateEndpoint(e.state.Endpoint, uint32(e.recovery.FwMark)); err != nil {
			return err
		}
	}
	if err := e.protection.Enable(ctx); err != nil {
		return err
	}
	if e.state.State == StateConnected {
		return e.protection.SetEndpoint(ctx, e.state.Endpoint, uint32(e.recovery.FwMark))
	}
	return nil
}

func (e *Engine) ProtectionStatus(ctx context.Context) (protection.Status, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.protection == nil {
		return protection.Status{}, errors.New("persistent protection is unavailable")
	}
	return e.protection.Status(ctx)
}
