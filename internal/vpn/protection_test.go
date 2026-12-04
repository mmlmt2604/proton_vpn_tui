package vpn

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"proton_vpn_tui/internal/protection"
)

type fakeProtection struct {
	calls       []string
	endpointErr error
	mark        uint32
	blockErr    error
}

func (p *fakeProtection) Enable(context.Context) error {
	p.calls = append(p.calls, "enable")
	return nil
}
func (p *fakeProtection) Disable(context.Context) error {
	p.calls = append(p.calls, "disable")
	return nil
}
func (p *fakeProtection) SetEndpoint(_ context.Context, endpoint string, mark uint32) error {
	p.mark = mark
	p.calls = append(p.calls, "endpoint:"+endpoint)
	return p.endpointErr
}
func (p *fakeProtection) Block(context.Context) error {
	p.calls = append(p.calls, "block")
	return p.blockErr
}
func (p *fakeProtection) Status(context.Context) (protection.Status, error) {
	return protection.Status{}, nil
}

func TestProtectionDisconnectBlocksEvenWithoutTunnelJournal(t *testing.T) {
	e := NewEngineWithDeps(nil, nil, filepath.Join(t.TempDir(), "missing"))
	p := &fakeProtection{}
	e.protection = p
	if err := e.Down(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p.calls, []string{"block"}) {
		t.Fatalf("calls = %v", p.calls)
	}
}

func TestProtectionEndpointFailureNeverMutatesTunnel(t *testing.T) {
	journal := filepath.Join(t.TempDir(), "state.json")
	e := NewEngineWithDeps(nil, nil, journal)
	failure := errors.New("endpoint unavailable")
	p := &fakeProtection{endpointErr: failure}
	e.protection = p
	if err := e.Up(WireGuardConfig{Endpoint: "vpn.example:51820"}); !errors.Is(err, failure) {
		t.Fatalf("error = %v", err)
	}
	if !reflect.DeepEqual(p.calls, []string{"endpoint:vpn.example:51820", "block"}) {
		t.Fatalf("calls = %v", p.calls)
	}
}

func TestProtectionFailurePreservesEnforcementError(t *testing.T) {
	endpointErr, blockErr := errors.New("endpoint"), errors.New("firewall")
	e := NewEngineWithDeps(nil, nil, filepath.Join(t.TempDir(), "state.json"))
	e.protection = &fakeProtection{endpointErr: endpointErr, blockErr: blockErr}
	err := e.Up(WireGuardConfig{Endpoint: "203.0.113.1:51820"})
	if !errors.Is(err, endpointErr) || !errors.Is(err, blockErr) {
		t.Fatalf("error = %v", err)
	}
}

func TestEnableProtectionRetainsConnectedEndpoint(t *testing.T) {
	e := NewEngineWithDeps(nil, nil, filepath.Join(t.TempDir(), "state.json"))
	p := &fakeProtection{}
	e.protection = p
	e.state = ConnectionStatus{State: StateConnected, Endpoint: "203.0.113.1:51820"}
	e.recovery.FwMark = 51823
	if err := e.SetProtection(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p.calls, []string{"enable", "endpoint:203.0.113.1:51820"}) || p.mark != 51823 {
		t.Fatalf("calls = %v, mark = %d", p.calls, p.mark)
	}
	if err := e.SetProtection(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if p.calls[2] != "disable" {
		t.Fatal(p.calls)
	}
}

func TestEnableProtectionRejectsUnusableActiveTunnelBeforeMutation(t *testing.T) {
	for name, tunnel := range map[string]struct {
		endpoint string
		mark     int
	}{
		"hostname": {"vpn.example:51820", 51823},
		"no mark":  {"203.0.113.1:51820", 0},
	} {
		t.Run(name, func(t *testing.T) {
			e := NewEngineWithDeps(nil, nil, filepath.Join(t.TempDir(), "state.json"))
			p := &fakeProtection{}
			e.protection = p
			e.state = ConnectionStatus{State: StateConnected, Endpoint: tunnel.endpoint}
			e.recovery.FwMark = tunnel.mark
			if err := e.SetProtection(context.Background(), true); err == nil {
				t.Fatal("enable accepted a tunnel it would cut off")
			}
			if len(p.calls) != 0 {
				t.Fatalf("protection mutated before rejection: %v", p.calls)
			}
		})
	}
}
