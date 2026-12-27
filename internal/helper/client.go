package helper

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"proton_vpn_tui/internal/vpn"
)

type HelperClient struct {
	conn net.Conn
	next atomic.Int64
}

const closeTimeout = 5 * time.Second

func NewClient(conn net.Conn) *HelperClient { return &HelperClient{conn: conn} }

func (h *HelperClient) Up(ctx context.Context, cfg vpn.WireGuardConfig) error {
	_, err := h.call(ctx, Request{Version: ProtocolVersion, Op: "up", Config: &cfg})
	return err
}

func (h *HelperClient) Down(ctx context.Context) error {
	_, err := h.call(ctx, Request{Version: ProtocolVersion, Op: "down"})
	return err
}

// Connect performs a single-RPC connect/switch inside the helper. When strict
// is true, legacy helpers that do not speak protocol v2 are rejected before
// any networking mutation.
func (h *HelperClient) Connect(ctx context.Context, cfg vpn.WireGuardConfig, strict bool) (vpn.ConnectionStatus, error) {
	resp, err := h.call(ctx, Request{
		Version: ProtocolVersion,
		Op:      "connect",
		Config:  &cfg,
		Strict:  strict,
	})
	if err != nil {
		if resp.Version < ProtocolVersion && strings.Contains(strings.ToLower(resp.Err), "unknown op") {
			return vpn.ConnectionStatus{}, ErrLegacyHelper
		}
		if resp.Status != nil {
			return *resp.Status, err
		}
		return vpn.ConnectionStatus{}, err
	}
	if strict && resp.Version < ProtocolVersion {
		return vpn.ConnectionStatus{}, ErrLegacyHelper
	}
	if resp.Status == nil {
		return vpn.ConnectionStatus{}, errors.New("missing status")
	}
	return *resp.Status, nil
}

// Disconnect performs an explicit disconnect (releasing strict kill-switch
// protection when active). If connected to a legacy v1 helper (which cannot
// have a strict session), it falls back to legacy down.
func (h *HelperClient) Disconnect(ctx context.Context) error {
	resp, err := h.call(ctx, Request{Version: ProtocolVersion, Op: "disconnect"})
	if err != nil {
		if resp.Version < ProtocolVersion && strings.Contains(strings.ToLower(resp.Err), "unknown op") {
			return h.Down(ctx)
		}
		return err
	}
	return nil
}

func (h *HelperClient) Status(ctx context.Context) (vpn.ConnectionStatus, error) {
	resp, err := h.call(ctx, Request{Version: ProtocolVersion, Op: "status"})
	if err != nil {
		return vpn.ConnectionStatus{}, err
	}
	if resp.Status == nil {
		return vpn.ConnectionStatus{}, errors.New("missing status")
	}
	return *resp.Status, nil
}

// Detach tells the helper to transfer any tunnel ownership acquired by this
// connection to the long-lived helper process.
func (h *HelperClient) Detach(ctx context.Context) error {
	_, err := h.call(ctx, Request{Version: ProtocolVersion, Op: "detach"})
	return err
}

// Close transfers ownership to the helper before closing the connection, so
// a routine client exit does not tear down a confirmed live tunnel.
func (h *HelperClient) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	_, detachErr := h.call(ctx, Request{Version: ProtocolVersion, Op: "detach"})
	return errors.Join(detachErr, h.conn.Close())
}

// Abort closes without detaching. ServeConn therefore retains ownership and
// retries tunnel teardown when it observes EOF.
func (h *HelperClient) Abort() error { return h.conn.Close() }

func (h *HelperClient) call(ctx context.Context, req Request) (Response, error) {
	req.ID = int(h.next.Add(1))
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}
	// net.Conn reads and writes do not observe context cancellation by
	// themselves. Expire the connection deadline when the context finishes so
	// a wedged privileged helper cannot block the TUI forever.
	deadlineSet := make(chan struct{})
	stopDeadline := context.AfterFunc(ctx, func() {
		_ = h.conn.SetDeadline(time.Now())
		close(deadlineSet)
	})
	defer func() {
		if !stopDeadline() {
			<-deadlineSet
		}
		_ = h.conn.SetDeadline(time.Time{})
	}()
	if err := WriteJSONLine(h.conn, req); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Response{}, ctxErr
		}
		return Response{}, err
	}
	var resp Response
	if err := ReadJSONLine(h.conn, &resp); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Response{}, ctxErr
		}
		return Response{}, err
	}
	if !resp.OK {
		return resp, errors.New(resp.Err)
	}
	return resp, nil
}
