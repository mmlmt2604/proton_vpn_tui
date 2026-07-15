package helper

import (
	"context"
	"errors"
	"net"
	"sync/atomic"

	"proton_vpn_tui/internal/vpn"
)

type HelperClient struct {
	conn net.Conn
	next atomic.Int64
}

func NewClient(conn net.Conn) *HelperClient { return &HelperClient{conn: conn} }

func (h *HelperClient) Up(ctx context.Context, cfg vpn.WireGuardConfig) error {
	_, err := h.call(ctx, Request{Op: "up", Config: &cfg})
	return err
}

func (h *HelperClient) Down(ctx context.Context) error {
	_, err := h.call(ctx, Request{Op: "down"})
	return err
}

func (h *HelperClient) Status(ctx context.Context) (vpn.ConnectionStatus, error) {
	resp, err := h.call(ctx, Request{Op: "status"})
	if err != nil {
		return vpn.ConnectionStatus{}, err
	}
	if resp.Status == nil {
		return vpn.ConnectionStatus{}, errors.New("missing status")
	}
	return *resp.Status, nil
}

// Detach tells the helper to keep the tunnel up after this connection ends;
// without it the helper tears the tunnel down when the client goes away.
func (h *HelperClient) Detach(ctx context.Context) error {
	_, err := h.call(ctx, Request{Op: "detach"})
	return err
}

// Close transfers ownership to the helper before closing the connection, so
// a routine client exit does not tear down a confirmed live tunnel.
func (h *HelperClient) Close() error {
	_, detachErr := h.call(context.Background(), Request{Op: "detach"})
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
	if err := WriteJSONLine(h.conn, req); err != nil {
		return Response{}, err
	}
	var resp Response
	if err := ReadJSONLine(h.conn, &resp); err != nil {
		return Response{}, err
	}
	if !resp.OK {
		return resp, errors.New(resp.Err)
	}
	return resp, nil
}
