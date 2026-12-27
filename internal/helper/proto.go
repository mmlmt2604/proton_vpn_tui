package helper

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"

	"proton_vpn_tui/internal/vpn"
)

// ProtocolVersion identifies the helper RPC wire protocol version. Version 2
// adds atomic connect/disconnect operations and strict kill-switch support.
const ProtocolVersion = 2

var ErrLegacyHelper = errors.New("running helper does not support strict kill switch (protocol v2 required); restart the helper")

type Request struct {
	Version int                  `json:"version,omitempty"`
	ID      int                  `json:"id"`
	Op      string               `json:"op"`
	Config  *vpn.WireGuardConfig `json:"config,omitempty"`
	Strict  bool                 `json:"strict,omitempty"`
}

type Response struct {
	Version int                   `json:"version,omitempty"`
	ID      int                   `json:"id"`
	OK      bool                  `json:"ok"`
	Err     string                `json:"err,omitempty"`
	Status  *vpn.ConnectionStatus `json:"status,omitempty"`
}

func ValidateOp(op string) error {
	switch op {
	case "up", "down", "status", "detach", "shutdown", "connect", "disconnect":
		return nil
	default:
		return errors.New("unknown op")
	}
}

func WriteJSONLine(w io.Writer, v any) error {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		return err
	}
	return nil
}

func ReadJSONLine(r io.Reader, v any) error {
	return json.NewDecoder(bufio.NewReader(r)).Decode(v)
}
