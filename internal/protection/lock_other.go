//go:build !linux && !darwin

package protection

import (
	"context"
	"fmt"
)

func (m *Manager) locked(context.Context, func() error) error {
	return fmt.Errorf("%w: protection requires Linux", ErrUnavailable)
}
