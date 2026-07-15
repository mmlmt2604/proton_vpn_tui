// Package diag provides in-process connection diagnostics: a latency probe
// and IPv6/DNS leak detection that read the kernel's own state instead of
// shelling out to external tools.
package diag

import (
	"context"
	"net"
	"time"
)

// DefaultProbeAddr is a well-known anycast endpoint reachable through the
// tunnel; timing a TCP handshake to it approximates round-trip latency over
// whatever path (tunnel or not) currently carries default-route traffic.
const DefaultProbeAddr = "1.1.1.1:443"

// Latency measures the TCP connect round-trip time to addr.
func Latency(ctx context.Context, addr string) (time.Duration, error) {
	d := net.Dialer{Timeout: 3 * time.Second}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, err
	}
	rtt := time.Since(start)
	_ = conn.Close()
	return rtt, nil
}
