package tui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"proton_vpn_tui/internal/profile"
	"proton_vpn_tui/internal/vpn/netcfg"
)

const ProtonDownloadsURL = "https://account.protonvpn.com/downloads"

type profileImportModel struct {
	path           string
	busy           bool
	openingBrowser bool
	preview        func(string) tea.Cmd
	openBrowser    func() tea.Cmd
}

func (m profileImportModel) Init() tea.Cmd { return nil }

func (m profileImportModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case errMsg:
		if m.openingBrowser {
			m.openingBrowser = false
		} else if m.busy {
			m.busy = false
		}
		return m, nil
	case profilePreviewMsg:
		if m.busy {
			m.busy = false
		}
		return m, nil
	case openBrowserDoneMsg:
		if m.openingBrowser {
			m.openingBrowser = false
		}
		return m, nil
	case tea.PasteMsg:
		if !m.busy && !m.openingBrowser {
			m.path += v.Content
		}
	case tea.KeyPressMsg:
		if m.busy || m.openingBrowser {
			return m, nil
		}
		switch v.Code {
		case tea.KeyEsc:
			return m, func() tea.Msg { return chooseMethodMsg{} }
		case tea.KeyEnter:
			if strings.TrimSpace(m.path) == "" {
				return m, nil
			}
			m.busy = true
			return m, m.previewCmd()
		case tea.KeyBackspace, tea.KeyDelete:
			m.path = trimLastRune(m.path)
		default:
			if m.path == "" && v.String() == "o" {
				m.openingBrowser = true
				return m, m.openBrowserCmd()
			}
			m.path += v.Text
		}
	}
	return m, nil
}

func (m profileImportModel) previewCmd() tea.Cmd {
	if m.preview == nil {
		return fakeCmd()
	}
	return m.preview(m.path)
}

func (m profileImportModel) openBrowserCmd() tea.Cmd {
	if m.openBrowser == nil {
		return fakeCmd()
	}
	return m.openBrowser()
}

func (m profileImportModel) View() tea.View {
	path := m.path
	if !m.busy && !m.openingBrowser {
		path += accentStyle.Render("█")
	}
	lines := []string{
		titleStyle.Render("Import a WireGuard profile"),
		"",
		"Sign in to Proton VPN and generate a WireGuard configuration.",
		keyStyle.Render("o") + dimStyle.Render(" open downloads page (when the path is empty)"),
		ProtonDownloadsURL,
		dimStyle.Render("For a path beginning with o, paste it or type ./ first."),
		"",
		dimStyle.Render("Profile path: ") + path,
	}
	if m.openingBrowser {
		lines = append(lines, "", accentStyle.Render("⟳ opening downloads page..."))
	} else if m.busy {
		lines = append(lines, "", accentStyle.Render("⟳ validating profile..."))
	}
	return tea.NewView(panel("import", strings.Join(lines, "\n"), 74))
}

type profileConfirmModel struct {
	profile profile.Profile
	busy    bool
	save    func(profile.Profile) tea.Cmd
}

func (m profileConfirmModel) Init() tea.Cmd { return nil }

func (m profileConfirmModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case errMsg:
		m.busy = false
		return m, nil
	case profileSavedMsg:
		m.busy = false
		m.profile = v.profile
		return m, nil
	case tea.KeyPressMsg:
		if m.busy {
			return m, nil
		}
		switch v.Code {
		case tea.KeyEsc:
			return m, func() tea.Msg { return backToImportMsg{} }
		case tea.KeyEnter:
			m.busy = true
			return m, m.saveCmd()
		}
	}
	return m, nil
}

func (m profileConfirmModel) saveCmd() tea.Cmd {
	if m.save == nil {
		return fakeCmd()
	}
	return m.save(m.profile)
}

func (m profileConfirmModel) View() tea.View {
	cfg := m.profile.Config
	ipv4, ipv6 := netcfg.RouteFamilies(cfg.AllowedIPs)
	lines := []string{
		titleStyle.Render("Confirm imported profile"),
		"",
		kv("Name", 20, m.profile.Name),
		kv("Endpoint", 20, cfg.Endpoint),
	}
	lines = appendListValues(lines, "Interface addresses", cfg.Addresses)
	lines = appendListValues(lines, "DNS servers", cfg.DNS)
	lines = appendListValues(lines, "Allowed IP networks", cfg.AllowedIPs)
	lines = append(lines,
		kv("MTU", 20, fmt.Sprintf("%d", cfg.MTU)),
		kv("IPv4 default route", 20, yesNo(ipv4)),
		kv("IPv6 default route", 20, yesNo(ipv6)),
	)
	if m.busy {
		lines = append(lines, "", accentStyle.Render("⟳ saving profile..."))
	}
	return tea.NewView(panel("preview", strings.Join(lines, "\n"), 78))
}

func appendListValues(lines []string, label string, values []string) []string {
	if len(values) == 0 {
		return append(lines, kv(label, 20, dimStyle.Render("none")))
	}
	lines = append(lines, kv(label, 20, values[0]))
	for _, value := range values[1:] {
		lines = append(lines, strings.Repeat(" ", 20)+value)
	}
	return lines
}

func yesNo(value bool) string {
	if value {
		return goodStyle.Render("yes")
	}
	return dimStyle.Render("no")
}
