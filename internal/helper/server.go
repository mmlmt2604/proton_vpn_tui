package helper

import (
	"errors"
	"io"
	"net"

	"proton_vpn_tui/internal/vpn"
)

type Engine interface {
	Up(vpn.WireGuardConfig) error
	Down() error
	Status() (vpn.ConnectionStatus, error)
	ReconcileStaleState() error
}

func CheckUID(peerUID, allowedUID int) error {
	if peerUID != allowedUID {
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
	defer func() {
		if !detached {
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
				resp.OK, resp.Err = false, err.Error()
			}
		case "down", "shutdown":
			if err := engine.Down(); err != nil {
				resp.OK, resp.Err = false, err.Error()
			}
		case "status":
			st, err := engine.Status()
			if err != nil {
				resp.OK, resp.Err = false, err.Error()
			} else {
				resp.Status = &st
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
