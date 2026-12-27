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

// StrictEngine is implemented by engines that support helper-owned strict
// kill-switch sessions, atomic connect/switch, and explicit disconnect.
type StrictEngine interface {
	Engine
	Connect(vpn.WireGuardConfig, vpn.ConnectOptions) (vpn.ConnectionStatus, error)
	Disconnect(callerUID int) error
	HandleShutdown() error
	IsStrictActive() bool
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

func engineStrictActive(engine Engine) bool {
	if se, ok := engine.(StrictEngine); ok {
		return se.IsStrictActive()
	}
	return false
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
		// Never release a strict kill-switch session on client EOF.
		if !detached && (ownsTunnel || cleanupRequired) && !engineStrictActive(engine) {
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
			_ = WriteJSONLine(conn, Response{Version: ProtocolVersion, ID: req.ID, OK: false, Err: err.Error()})
			continue
		}
		resp := Response{Version: ProtocolVersion, ID: req.ID, OK: true}
		switch req.Op {
		case "connect":
			if req.Config == nil {
				resp.OK, resp.Err = false, "missing config"
			} else if se, ok := engine.(StrictEngine); ok {
				st, err := se.Connect(*req.Config, vpn.ConnectOptions{
					Strict:   req.Strict,
					OwnerUID: peerUID,
				})
				resp.Status = &st
				if err != nil {
					if !req.Strict && !se.IsStrictActive() {
						cleanupRequired = true
					}
					resp.OK, resp.Err = false, err.Error()
				} else {
					if !req.Strict {
						ownsTunnel = true
					}
					cleanupRequired = false
				}
			} else if req.Strict {
				resp.OK, resp.Err = false, ErrLegacyHelper.Error()
			} else if err := engine.Up(*req.Config); err != nil {
				cleanupRequired = true
				resp.OK, resp.Err = false, err.Error()
			} else {
				ownsTunnel = true
				cleanupRequired = false
				if st, err := engine.Status(); err == nil {
					resp.Status = &st
				}
			}
		case "disconnect":
			if se, ok := engine.(StrictEngine); ok {
				if err := se.Disconnect(peerUID); err != nil {
					if !se.IsStrictActive() {
						cleanupRequired = true
					}
					resp.OK, resp.Err = false, err.Error()
				} else {
					ownsTunnel = false
					cleanupRequired = false
				}
				if st, err := engine.Status(); err == nil {
					resp.Status = &st
				}
			} else if err := engine.Down(); err != nil {
				cleanupRequired = true
				resp.OK, resp.Err = false, err.Error()
			} else {
				ownsTunnel = false
				cleanupRequired = false
			}
		case "up":
			if engineStrictActive(engine) {
				resp.OK, resp.Err = false, "legacy up rejected while strict kill switch is active"
			} else if req.Config == nil {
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
			if engineStrictActive(engine) {
				resp.OK, resp.Err = false, "legacy " + req.Op + " rejected while strict kill switch is active; use explicit disconnect"
			} else if err := engine.Down(); err != nil {
				cleanupRequired = true
				resp.OK, resp.Err = false, err.Error()
			} else {
				ownsTunnel = false
				cleanupRequired = false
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
		if req.Op == "detach" || (req.Op == "shutdown" && resp.OK) {
			return nil
		}
	}
}

func HandleSignal(engine Engine) {
	if se, ok := engine.(StrictEngine); ok {
		_ = se.HandleShutdown()
		return
	}
	_ = engine.Down()
}
