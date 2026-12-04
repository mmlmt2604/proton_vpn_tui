package helper

import (
	"context"
	"errors"
	"io"
	"net"

	"proton_vpn_tui/internal/protection"
	"proton_vpn_tui/internal/vpn"
)

type Engine interface {
	Up(vpn.WireGuardConfig) error
	Down() error
	Status() (vpn.ConnectionStatus, error)
	ReconcileStaleState() error
}

func CheckUID(peerUID, allowedUID int) error {
	// Root is always allowed to recover or stop a helper originally started
	// for an unprivileged user. No non-root UID gains access through this
	// exception.
	if peerUID != 0 && peerUID != allowedUID {
		return errors.New("helper rejected client UID")
	}
	return nil
}

func ServeConn(conn net.Conn, engine Engine, peerUID, allowedUID int) error {
	defer conn.Close()
	if err := CheckUID(peerUID, allowedUID); err != nil {
		return err
	}
	detached := false
	ownsTunnel := false
	cleanupRequired := false
	defer func() {
		if !detached && (ownsTunnel || cleanupRequired) {
			_ = engine.Down()
		}
	}()
	for {
		var req Request
		if err := ReadJSONLine(conn, &req); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if err := ValidateOp(req.Op); err != nil {
			_ = WriteJSONLine(conn, Response{ID: req.ID, OK: false, Err: err.Error()})
			continue
		}
		resp := Response{ID: req.ID, OK: true}
		switch req.Op {
		case "up":
			if req.Config == nil {
				resp.OK, resp.Err = false, "missing config"
			} else if err := engine.Up(*req.Config); err != nil {
				// A failed Up may have partially mutated privileged networking
				// state. Retry cleanup on EOF, but do not make a read-only client
				// an owner merely because it connected.
				cleanupRequired = true
				resp.OK, resp.Err = false, err.Error()
			} else {
				ownsTunnel = true
				cleanupRequired = false
			}
		case "down", "shutdown":
			if err := engine.Down(); err != nil {
				cleanupRequired = true
				resp.OK, resp.Err = false, err.Error()
			} else {
				ownsTunnel = false
				cleanupRequired = false
			}
		case "status":
			st, err := engine.Status()
			resp.Status = &st
			if err != nil {
				resp.OK, resp.Err = false, err.Error()
			}
		case "protection-enable", "protection-disable", "protection-status":
			controller, ok := engine.(interface {
				SetProtection(context.Context, bool) error
				ProtectionStatus(context.Context) (protection.Status, error)
			})
			if !ok {
				resp.OK, resp.Err = false, "persistent protection is unavailable"
				break
			}
			ctx := context.Background()
			if req.Op != "protection-status" {
				if err := controller.SetProtection(ctx, req.Op == "protection-enable"); err != nil {
					resp.OK, resp.Err = false, err.Error()
					break
				}
			}
			status, err := controller.ProtectionStatus(ctx)
			if err != nil {
				resp.OK, resp.Err = false, err.Error()
			} else {
				resp.Protection = &status
			}
		case "detach":
			detached = true
		}
		if err := WriteJSONLine(conn, resp); err != nil {
			return err
		}
		if req.Op == "detach" || req.Op == "shutdown" {
			return nil
		}
	}
}

func HandleSignal(engine Engine) { _ = engine.Down() }
