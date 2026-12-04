package helper

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"

	"proton_vpn_tui/internal/protection"
	"proton_vpn_tui/internal/vpn"
)

type Request struct {
	ID     int                  `json:"id"`
	Op     string               `json:"op"`
	Config *vpn.WireGuardConfig `json:"config,omitempty"`
}

type Response struct {
	ID         int                   `json:"id"`
	OK         bool                  `json:"ok"`
	Err        string                `json:"err,omitempty"`
	Status     *vpn.ConnectionStatus `json:"status,omitempty"`
	Protection *protection.Status    `json:"protection,omitempty"`
}

func ValidateOp(op string) error {
	switch op {
	case "up", "down", "status", "detach", "shutdown", "protection-enable", "protection-disable", "protection-status":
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
