package tui

import (
	"math"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// btop-inspired theme: cool borders, bright panel titles, a green→yellow→red
// gradient for load meters, and distinct colors for rx/tx graphs.
var (
	cBorder = lipgloss.Color("#4a6a8a")
	cTitle  = lipgloss.Color("#87d7ff")
	cKey    = lipgloss.Color("#ff8787")
	cDim    = lipgloss.Color("245")
	cGood   = lipgloss.Color("#5fd75f")
	cWarn   = lipgloss.Color("#d7d75f")
	cBad    = lipgloss.Color("#ff5f5f")
	cRx     = lipgloss.Color("#5fd7af")
	cTx     = lipgloss.Color("#af87ff")
	cAccent = lipgloss.Color("#8787ff")

	titleStyle  = lipgloss.NewStyle().Bold(true).Foreground(cTitle)
	borderStyle = lipgloss.NewStyle().Foreground(cBorder)
	dimStyle    = lipgloss.NewStyle().Foreground(cDim)
	keyStyle    = lipgloss.NewStyle().Bold(true).Foreground(cKey)
	goodStyle   = lipgloss.NewStyle().Foreground(cGood)
	warnStyle   = lipgloss.NewStyle().Foreground(cWarn)
	badStyle    = lipgloss.NewStyle().Bold(true).Foreground(cBad)
	rxStyle     = lipgloss.NewStyle().Foreground(cRx)
	txStyle     = lipgloss.NewStyle().Foreground(cTx)
	accentStyle = lipgloss.NewStyle().Foreground(cAccent)
	selStyle    = lipgloss.NewStyle().Bold(true).Background(lipgloss.Color("237"))
)

// panel draws a btop-style box: rounded border with the title embedded in the
// top edge. Content lines are clipped and padded to the inner width.
func panel(title, content string, w int) string {
	if w < len(title)+8 {
		w = len(title) + 8
	}
	inner := w - 4
	var b strings.Builder
	fill := w - lipgloss.Width(title) - 7
	if fill < 0 {
		fill = 0
	}
	b.WriteString(borderStyle.Render("╭─┤ ") + titleStyle.Render(title) + borderStyle.Render(" ├"+strings.Repeat("─", fill)+"╮"))
	for _, line := range strings.Split(content, "\n") {
		line = ansi.Truncate(line, inner, "…")
		pad := inner - lipgloss.Width(line)
		if pad < 0 {
			pad = 0
		}
		b.WriteString("\n" + borderStyle.Render("│") + " " + line + strings.Repeat(" ", pad) + " " + borderStyle.Render("│"))
	}
	b.WriteString("\n" + borderStyle.Render("╰"+strings.Repeat("─", w-2)+"╯"))
	return b.String()
}

// meterBar renders a btop-style gradient meter for a 0–100 percentage: cells
// fill left to right, colored green→yellow→red by position.
func meterBar(pct, w int) string {
	if w < 1 {
		w = 1
	}
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	filled := pct * w / 100
	if pct > 0 && filled == 0 {
		filled = 1
	}
	var b strings.Builder
	for i := 0; i < w; i++ {
		if i >= filled {
			b.WriteString(borderStyle.Render("░"))
			continue
		}
		frac := float64(i) / float64(w)
		switch {
		case frac < 0.5:
			b.WriteString(goodStyle.Render("█"))
		case frac < 0.8:
			b.WriteString(warnStyle.Render("█"))
		default:
			b.WriteString(badStyle.Render("█"))
		}
	}
	return b.String()
}

var sparkBlocks = []rune(" ▁▂▃▄▅▆▇█")

// sparkline renders the last w values as a two-row block graph (latest value
// on the right), scaled to the largest value in view.
func sparkline(vals []float64, w int, style lipgloss.Style) string {
	if w < 1 {
		w = 1
	}
	if len(vals) > w {
		vals = vals[len(vals)-w:]
	}
	max := 1.0
	for _, v := range vals {
		if v > max {
			max = v
		}
	}
	pad := w - len(vals)
	top := make([]rune, 0, w)
	bot := make([]rune, 0, w)
	for i := 0; i < pad; i++ {
		top = append(top, ' ')
		bot = append(bot, ' ')
	}
	for _, v := range vals {
		lvl := int(math.Round(v / max * 16))
		if v > 0 && lvl == 0 {
			lvl = 1
		}
		if lvl < 0 {
			lvl = 0
		} else if lvl > 16 {
			lvl = 16
		}
		t := lvl - 8
		if t < 0 {
			t = 0
		}
		bl := lvl
		if bl > 8 {
			bl = 8
		}
		top = append(top, sparkBlocks[t])
		bot = append(bot, sparkBlocks[bl])
	}
	return style.Render(string(top)) + "\n" + style.Render(string(bot))
}

// sparklineRow is a single-row variant for inline graphs.
func sparklineRow(vals []float64, w int, style lipgloss.Style) string {
	if w < 1 {
		w = 1
	}
	if len(vals) > w {
		vals = vals[len(vals)-w:]
	}
	max := 1.0
	for _, v := range vals {
		if v > max {
			max = v
		}
	}
	out := make([]rune, 0, w)
	for _, v := range vals {
		lvl := int(math.Round(v / max * 8))
		if v > 0 && lvl == 0 {
			lvl = 1
		}
		if lvl < 0 {
			lvl = 0
		} else if lvl > 8 {
			lvl = 8
		}
		out = append(out, sparkBlocks[lvl])
	}
	return style.Render(string(out))
}

// hints renders a key-hint bar from alternating key, description pairs.
func hints(pairs ...string) string {
	var parts []string
	for i := 0; i+1 < len(pairs); i += 2 {
		parts = append(parts, keyStyle.Render(pairs[i])+" "+dimStyle.Render(pairs[i+1]))
	}
	return strings.Join(parts, dimStyle.Render("  │  "))
}

// kv renders a dim right-padded label followed by its value.
func kv(label string, w int, value string) string {
	if pad := w - len(label); pad > 0 {
		label += strings.Repeat(" ", pad)
	}
	return dimStyle.Render(label) + value
}
