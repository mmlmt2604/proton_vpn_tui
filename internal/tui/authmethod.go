package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
)

type authMethodModel struct {
	index int
}

func (m authMethodModel) Init() tea.Cmd { return nil }

func (m authMethodModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	key, ok := msg.(tea.KeyPressMsg)
	if !ok {
		return m, nil
	}
	switch {
	case key.Code == tea.KeyUp || key.String() == "k":
		m.index = 0
	case key.Code == tea.KeyDown || key.String() == "j":
		m.index = 1
	case key.Code == tea.KeyEnter:
		if m.index == 1 {
			return m, func() tea.Msg { return chooseLegacyLoginMsg{} }
		}
		return m, func() tea.Msg { return chooseImportMsg{} }
	}
	return m, nil
}

func (m authMethodModel) View() tea.View {
	options := []struct {
		label string
		note  string
	}{
		{"Import WireGuard profile", "Recommended"},
		{"Sign in with Proton Account", "Advanced / unofficial"},
	}
	lines := []string{titleStyle.Render("Set up Proton VPN"), ""}
	for i, option := range options {
		cursor := "  "
		label := option.label
		if i == m.index {
			cursor = keyStyle.Render("▶ ")
			label = selStyle.Render(label)
		}
		lines = append(lines, cursor+label+"    "+dimStyle.Render(option.note))
	}
	return tea.NewView(panel("setup", strings.Join(lines, "\n"), 62))
}
