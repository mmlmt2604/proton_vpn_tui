package tui

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
)

type authMethodModel struct {
	index int
}

func (m authMethodModel) Init() tea.Cmd { return nil }

func (m authMethodModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	key, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	switch {
	case key.Type == tea.KeyUp || key.String() == "k":
		m.index = 0
	case key.Type == tea.KeyDown || key.String() == "j":
		m.index = 1
	case key.Type == tea.KeyEnter:
		if m.index == 1 {
			return m, func() tea.Msg { return chooseLegacyLoginMsg{} }
		}
		return m, func() tea.Msg { return chooseImportMsg{} }
	}
	return m, nil
}

func (m authMethodModel) View() string {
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
	return panel("setup", strings.Join(lines, "\n"), 62)
}
