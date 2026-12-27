package tui

import (
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"proton_vpn_tui/internal/api"
	"proton_vpn_tui/internal/diag"
	"proton_vpn_tui/internal/vpn"
)

// histCap bounds the rate/latency history rings; 300 samples at the 2s stats
// tick covers ten minutes, more than any realistic panel width.
const histCap = 300

// qualityWindow is how many recent latency probes feed the jitter and loss
// figures; 30 probes at the 2s tick is a one-minute window.
const qualityWindow = 30

type dashboardModel struct {
	status     vpn.ConnectionStatus
	connected  bool
	width      int
	height     int
	lastRx     int64
	lastTx     int64
	rxRate     int64
	txRate     int64
	rxHist     []float64
	txHist     []float64
	latHist    []float64
	latency    time.Duration
	latencyErr error
	hasLatency bool
	// latOK records recent probe outcomes (true = reply) so the failure rate
	// can stand in for packet loss.
	latOK    []bool
	realIP   string
	pubIP    string
	pubIPErr error
	hasPubIP bool
	leak     diag.LeakReport
	leakErr  error
	hasLeak  bool
	leakBusy bool
	// flaps counts tunnel bounces, detected as counter resets between samples
	// while connected.
	flaps      int
	disconnect func() tea.Cmd
	checkLeaks func() tea.Cmd
	checkIP    func() tea.Cmd
}

func pushHist(h []float64, v float64) []float64 {
	h = append(h, v)
	if len(h) > histCap {
		h = h[len(h)-histCap:]
	}
	return h
}

func (m dashboardModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case connStatusMsg:
		first := m.lastRx == 0 && m.lastTx == 0 && len(m.rxHist) == 0
		// Counters diff over the stats tick interval, so normalize to per-second
		// before rendering as a rate.
		m.rxRate = (v.st.RxBytes - m.lastRx) / int64(statsInterval/time.Second)
		m.txRate = (v.st.TxBytes - m.lastTx) / int64(statsInterval/time.Second)
		if first {
			// The first sample diffs against zero counters and would graph as a
			// giant spike; record it as idle instead.
			m.rxRate, m.txRate = 0, 0
		}
		// Counters reset when the tunnel reconnects, which would yield a
		// negative diff; treat that sample as idle and, if it happened while we
		// were connected, count it as a tunnel flap.
		if !first && m.connected && v.st.State == vpn.StateConnected && (m.rxRate < 0 || m.txRate < 0) {
			m.flaps++
		}
		if m.rxRate < 0 {
			m.rxRate = 0
		}
		if m.txRate < 0 {
			m.txRate = 0
		}
		m.lastRx, m.lastTx = v.st.RxBytes, v.st.TxBytes
		m.rxHist = pushHist(m.rxHist, float64(m.rxRate))
		m.txHist = pushHist(m.txHist, float64(m.txRate))
		m.status = v.st
		m.connected = v.st.State == vpn.StateConnected
	case latencyMsg:
		m.latency, m.latencyErr, m.hasLatency = v.d, v.err, true
		m.latOK = append(m.latOK, v.err == nil)
		if len(m.latOK) > qualityWindow {
			m.latOK = m.latOK[len(m.latOK)-qualityWindow:]
		}
		if v.err == nil {
			m.latHist = pushHist(m.latHist, float64(v.d.Milliseconds()))
		}
	case publicIPMsg:
		if v.real {
			// Only trust a baseline taken while the tunnel is down; a "real IP"
			// sampled through the VPN would make the leak comparison vacuous.
			if v.err == nil && !m.connected {
				m.realIP = v.ip
			}
		} else {
			m.pubIP, m.pubIPErr, m.hasPubIP = v.ip, v.err, true
		}
	case leakMsg:
		m.leak, m.leakErr, m.hasLeak = v.rep, v.err, true
		m.leakBusy = false
	case tea.KeyMsg:
		if !m.connected && !m.status.Protection.IsStrict() {
			return m, nil
		}
		switch v.String() {
		case "d":
			if m.disconnect != nil {
				return m, m.disconnect()
			}
			return m, fakeCmd()
		case "q":
			if !m.connected || m.status.Protection.IsStrict() {
				return m, nil
			}
			if m.disconnect != nil {
				return m, m.disconnect()
			}
			return m, fakeCmd()
		case "s", "r":
			if v.String() == "r" && m.connected {
				return m, nil
			}
			return m, func() tea.Msg { return switchServersMsg{} }
		case "l":
			if !m.connected {
				return m, nil
			}
			m.leakBusy = true
			var cmds []tea.Cmd
			if m.checkLeaks != nil {
				cmds = append(cmds, m.checkLeaks())
			}
			if m.checkIP != nil {
				cmds = append(cmds, m.checkIP())
			}
			if len(cmds) == 0 {
				return m, fakeCmd()
			}
			return m, tea.Batch(cmds...)
		}
	}
	return m, nil
}

func (m dashboardModel) Init() tea.Cmd { return nil }

func (m dashboardModel) View() string {
	w := m.width
	if w <= 0 {
		w = 84
	}
	st := m.status
	switch st.State {
	case vpn.StateConnected:
		left := w / 2
		right := w - left
		conn, sec := m.connectionView(), m.securityView()
		// Pad the shorter panel so the two boxes bottom out on the same row.
		for lipgloss.Height(conn) < lipgloss.Height(sec) {
			conn += "\n"
		}
		for lipgloss.Height(sec) < lipgloss.Height(conn) {
			sec += "\n"
		}
		top := lipgloss.JoinHorizontal(lipgloss.Top,
			panel("connection", conn, left),
			panel("security", sec, right))
		return top + "\n" + panel("network", m.networkView(w-4), w)
	case vpn.StateConnecting:
		return accentStyle.Render("⟳ Connecting...")
	case vpn.StateError:
		if st.Protection == vpn.ProtectionBlocked {
			msg := warnStyle.Render("■ Traffic blocked") + "\n" + badStyle.Render("✗ Error: "+st.Err)
			if st.ProtectionDetail != "" {
				msg += "\n" + dimStyle.Render(st.ProtectionDetail)
			}
			msg += "\n" + dimStyle.Render("press s/r to reconnect or d to disconnect and release the kill switch")
			return panel("protection", msg, w)
		}
		if st.Protection == vpn.ProtectionUnknown {
			msg := badStyle.Render("✗ Protection unknown") + "\n" + badStyle.Render("✗ Error: "+st.Err)
			if st.ProtectionDetail != "" {
				msg += "\n" + dimStyle.Render(st.ProtectionDetail)
			}
			return panel("protection", msg, w)
		}
		return badStyle.Render("✗ Error: " + st.Err)
	default:
		if st.Protection == vpn.ProtectionBlocked {
			msg := warnStyle.Render("■ Traffic blocked")
			if st.ProtectionDetail != "" {
				msg += "\n" + dimStyle.Render(st.ProtectionDetail)
			}
			msg += "\n" + dimStyle.Render("press s/r to reconnect or d to disconnect and release the kill switch")
			return panel("protection", msg, w)
		}
		if st.Protection == vpn.ProtectionUnknown {
			return panel("protection", badStyle.Render("✗ Protection unknown"), w)
		}
		return dimStyle.Render("Disconnected")
	}
}

func (m dashboardModel) connectionView() string {
	st := m.status
	var b strings.Builder
	b.WriteString(kv("server", 11, titleStyle.Render(st.Server)+dimStyle.Render("  ("+st.Backend+" backend)")) + "\n")
	vpnIP := "—"
	if st.ExitIP != "" {
		vpnIP = st.ExitIP
	}
	b.WriteString(kv("vpn ip", 11, vpnIP) + "\n")
	loc := "—"
	if st.Country != "" {
		loc = st.Country
		if st.City != "" {
			loc = st.City + ", " + st.Country
		}
	}
	b.WriteString(kv("location", 11, loc) + "\n")
	b.WriteString(kv("load", 11, meterBar(st.ServerLoad, 14)+fmt.Sprintf(" %3d%%", st.ServerLoad)) + "\n")
	if st.Endpoint != "" {
		b.WriteString(kv("endpoint", 11, st.Endpoint+dimStyle.Render(fmt.Sprintf(" mtu %d", st.MTU))) + "\n")
	}
	if names := featureNames(st.Features); len(names) > 0 {
		b.WriteString(kv("features", 11, accentStyle.Render(strings.Join(names, " · "))) + "\n")
	}
	uptime := "—"
	if !st.Since.IsZero() {
		uptime = time.Since(st.Since).Round(time.Second).String()
	}
	if m.flaps > 0 {
		uptime += "  " + warnStyle.Render(fmt.Sprintf("(flaps %d)", m.flaps))
	}
	b.WriteString(kv("uptime", 11, uptime) + "\n")
	b.WriteString(kv("handshake", 11, m.handshakeView()) + "\n")
	b.WriteString(m.latencyView())
	if q := m.qualityView(); q != "" {
		b.WriteString("\n" + q)
	}
	return b.String()
}

// handshakeStale is the age past which a WireGuard handshake signals a dead
// tunnel: with PersistentKeepalive at 25s a healthy peer rekeys well within
// two minutes, so silence beyond that means traffic has stopped flowing.
const (
	handshakeWarn  = 2 * time.Minute
	handshakeStale = 3 * time.Minute
)

// handshakeView renders the handshake age color-coded by staleness, the
// dashboard's main dead-tunnel alarm.
func (m dashboardModel) handshakeView() string {
	if m.status.LastHandshake.IsZero() {
		return "—"
	}
	age := time.Since(m.status.LastHandshake)
	s := age.Round(time.Second).String() + " ago"
	switch {
	case age >= handshakeStale:
		return badStyle.Render(s + " — tunnel stalled?")
	case age >= handshakeWarn:
		return warnStyle.Render(s)
	default:
		return goodStyle.Render(s)
	}
}

// featureNames expands the api.ServerFeatures bitmask carried in
// ConnectionStatus into display badges.
func featureNames(f int) []string {
	var out []string
	for _, p := range []struct {
		bit  api.ServerFeatures
		name string
	}{
		{api.FeatureSecureCore, "secure-core"},
		{api.FeatureTor, "tor"},
		{api.FeatureP2P, "p2p"},
		{api.FeatureStreaming, "streaming"},
		{api.FeatureIPv6, "ipv6"},
	} {
		if api.ServerFeatures(f)&p.bit != 0 {
			out = append(out, p.name)
		}
	}
	return out
}

// qualityView derives jitter (mean delta between consecutive RTT samples) and
// loss (failed-probe rate) from the recent latency window. Both are
// approximations from a 2s TCP-connect probe, not per-packet ICMP figures.
func (m dashboardModel) qualityView() string {
	if len(m.latOK) == 0 {
		return ""
	}
	fails := 0
	for _, ok := range m.latOK {
		if !ok {
			fails++
		}
	}
	lossPct := fails * 100 / len(m.latOK)
	lossStyle := goodStyle
	switch {
	case lossPct >= 20:
		lossStyle = badStyle
	case lossPct > 0:
		lossStyle = warnStyle
	}
	line := dimStyle.Render("Quality: ") + lossStyle.Render(fmt.Sprintf("loss %d%%", lossPct))
	hist := m.latHist
	if len(hist) > qualityWindow {
		hist = hist[len(hist)-qualityWindow:]
	}
	if len(hist) >= 2 {
		var sum float64
		for i := 1; i < len(hist); i++ {
			d := hist[i] - hist[i-1]
			if d < 0 {
				d = -d
			}
			sum += d
		}
		jitter := sum / float64(len(hist)-1)
		jStyle := goodStyle
		switch {
		case jitter >= 50:
			jStyle = badStyle
		case jitter >= 15:
			jStyle = warnStyle
		}
		line += dimStyle.Render(" · ") + jStyle.Render(fmt.Sprintf("jitter %.0fms", jitter))
	}
	return line
}

func (m dashboardModel) latencyView() string {
	if !m.hasLatency {
		return dimStyle.Render("Latency: measuring...")
	}
	if m.latencyErr != nil {
		return warnStyle.Render("Latency: unavailable (" + m.latencyErr.Error() + ")")
	}
	ms := m.latency.Milliseconds()
	style := goodStyle
	switch {
	case ms >= 180:
		style = badStyle
	case ms >= 80:
		style = warnStyle
	}
	line := "Latency: " + style.Render(m.latency.Round(time.Millisecond).String())
	if len(m.latHist) > 1 {
		line += "  " + sparklineRow(m.latHist, 24, accentStyle)
	}
	return line
}

func (m dashboardModel) securityView() string {
	var b strings.Builder
	b.WriteString(m.protectionView() + "\n")
	b.WriteString(m.publicIPView() + "\n")
	switch {
	case m.leakBusy:
		b.WriteString(accentStyle.Render("⟳ Leak check: running..."))
		return b.String()
	case !m.hasLeak:
		b.WriteString(dimStyle.Render("Leak check: pending..."))
		return b.String()
	case m.leakErr != nil:
		b.WriteString(badStyle.Render("✗ Leak check failed: " + m.leakErr.Error()))
		return b.String()
	}
	if m.leak.DNSLeak() {
		b.WriteString(badStyle.Render("✗ DNS: LEAK — resolver(s) routed outside tunnel: "+dnsLeakRoutesView(m.leak.DNSLeaks)) + "\n")
	} else if len(m.leak.DNSServers) == 0 {
		b.WriteString(warnStyle.Render("? DNS: no resolvers found") + "\n")
	} else {
		b.WriteString(goodStyle.Render("✓ DNS: routed through pvpn0 ("+strings.Join(m.leak.DNSServers, ", ")+")") + "\n")
	}
	if m.leak.IPv6Leak {
		b.WriteString(badStyle.Render("✗ IPv6: LEAK — default route via " + strings.Join(m.leak.IPv6Routes, ", ") + " bypasses tunnel"))
	} else {
		b.WriteString(goodStyle.Render("✓ IPv6: ok"))
	}
	return b.String()
}

func dnsLeakRoutesView(routes []diag.DNSLeakRoute) string {
	items := make([]string, 0, len(routes))
	for _, route := range routes {
		items = append(items, route.Resolver+" via "+route.Interface)
	}
	return strings.Join(items, ", ")
}

func (m dashboardModel) protectionView() string {
	switch m.status.Protection.Normalized() {
	case vpn.ProtectionArmed:
		return goodStyle.Render("✓ Kill switch: strict (armed)")
	case vpn.ProtectionBlocked:
		return warnStyle.Render("■ Kill switch: Traffic blocked")
	case vpn.ProtectionUnknown:
		return badStyle.Render("✗ Kill switch: Protection unknown")
	default:
		return dimStyle.Render("• Kill switch: standard (route fallback)")
	}
}

// publicIPView verifies the tunnel actually changed the egress address by
// comparing the public IP seen through the VPN against the pre-connect one.
func (m dashboardModel) publicIPView() string {
	if !m.hasPubIP {
		return dimStyle.Render("? Public IP: checking...")
	}
	if m.pubIPErr != nil {
		return warnStyle.Render("? Public IP: unavailable (" + m.pubIPErr.Error() + ")")
	}
	if m.realIP != "" && m.pubIP == m.realIP {
		return badStyle.Render("✗ Public IP: UNCHANGED (" + m.pubIP + ") — traffic is not going through the tunnel")
	}
	line := goodStyle.Render("✓ Public IP: " + m.pubIP)
	if m.realIP != "" {
		line += "\n" + dimStyle.Render("  real ip hidden (was "+m.realIP+")")
	}
	return line
}

// networkView lays out download and upload as two side-by-side graph columns,
// like btop's net box: a rate/total line above a two-row sparkline.
func (m dashboardModel) networkView(inner int) string {
	st := m.status
	half := (inner - 2) / 2
	if half < 10 {
		half = 10
	}
	rx := rxStyle.Render("▼ rx "+formatBytes(m.rxRate)+"/s") + dimStyle.Render("  total "+formatBytes(st.RxBytes)) + "\n" +
		dimStyle.Render(peakAvgLine(m.rxHist, st.RxBytes, st.Since)) + "\n" +
		sparkline(m.rxHist, half, rxStyle)
	tx := txStyle.Render("▲ tx "+formatBytes(m.txRate)+"/s") + dimStyle.Render("  total "+formatBytes(st.TxBytes)) + "\n" +
		dimStyle.Render(peakAvgLine(m.txHist, st.TxBytes, st.Since)) + "\n" +
		sparkline(m.txHist, half, txStyle)
	total := kv("total traffic", 15, titleStyle.Render(formatBytes(st.RxBytes+st.TxBytes)))
	return total + "\n" + lipgloss.JoinHorizontal(lipgloss.Top, lipgloss.NewStyle().Width(half).Render(rx), "  ", tx)
}

// peakAvgLine summarizes a direction's history: the highest sampled rate and
// the session average (total bytes over connection uptime).
func peakAvgLine(hist []float64, total int64, since time.Time) string {
	var peak float64
	for _, v := range hist {
		if v > peak {
			peak = v
		}
	}
	line := "peak " + formatBytes(int64(peak)) + "/s"
	if up := time.Since(since); !since.IsZero() && up >= time.Second {
		line += " · avg " + formatBytes(int64(float64(total)/up.Seconds())) + "/s"
	}
	return line
}

func formatBytes(n int64) string {
	if n < 0 {
		n = 0
	}
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGT"[exp])
}
