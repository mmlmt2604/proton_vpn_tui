package helper

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"proton_vpn_tui/internal/protection"
	"proton_vpn_tui/internal/vpn"
)

type HelperClient struct {
	conn net.Conn
	next atomic.Int64
}

const closeTimeout = 5 * time.Second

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
		if resp.Status != nil {
			return *resp.Status, err
		}
		return vpn.ConnectionStatus{}, err
	}
	if resp.Status == nil {
		return vpn.ConnectionStatus{}, errors.New("missing status")
	}
	return *resp.Status, nil
}

func (h *HelperClient) Protection(ctx context.Context, action string) (protection.Status, error) {
	if action != "enable" && action != "disable" && action != "status" {
		return protection.Status{}, errors.New("unknown protection action")
	}
	resp, err := h.call(ctx, Request{Op: "protection-" + action})
	if err != nil {
		return protection.Status{}, err
	}
	if resp.Protection == nil {
		return protection.Status{}, errors.New("missing protection status")
	}
	return *resp.Protection, nil
}

// Detach tells the helper to transfer any tunnel ownership acquired by this
// connection to the long-lived helper process.
func (h *HelperClient) Detach(ctx context.Context) error {
	_, err := h.call(ctx, Request{Op: "detach"})
	return err
}

// Close transfers ownership to the helper before closing the connection, so
// a routine client exit does not tear down a confirmed live tunnel.
func (h *HelperClient) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	_, detachErr := h.call(ctx, Request{Op: "detach"})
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
