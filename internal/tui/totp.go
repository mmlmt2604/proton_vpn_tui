package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
)

type totpModel struct {
	code   string
	busy   bool
	err    error
	submit func(code string) tea.Cmd
}

func (m totpModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if v, ok := msg.(errMsg); ok {
		m.err = v.err
		m.busy = false
		return m, nil
	}
	if m.busy {
		return m, nil
	}
	var text string
	switch v := msg.(type) {
	case tea.PasteMsg:
		text = v.Content
	case tea.KeyPressMsg:
		switch v.Code {
		case tea.KeyBackspace:
			m.code = trimLastRune(m.code)
		case tea.KeyEnter:
			if len(m.code) == 6 {
				m.busy = true
				return m, m.submitCmd()
			}
		default:
			text = v.Text
		}
	}
	for _, r := range text {
		if r < '0' || r > '9' {
			return m, nil
		}
	}
	if remaining := 6 - len(m.code); len(text) > remaining {
		text = text[:remaining]
	}
	m.code += text
	return m, nil
}

func (m totpModel) submitCmd() tea.Cmd {
	if m.submit == nil {
		return fakeCmd()
	}
	return m.submit(m.code)
}

func (m totpModel) Init() tea.Cmd { return nil }

func (m totpModel) View() tea.View {
	digits := make([]string, 0, 6)
	for i := 0; i < 6; i++ {
		if i < len(m.code) {
			digits = append(digits, titleStyle.Render(string(m.code[i])))
		} else if i == len(m.code) {
			digits = append(digits, accentStyle.Render("█"))
		} else {
			digits = append(digits, dimStyle.Render("_"))
		}
	}
	v := titleStyle.Render("Two-factor authentication") + "\n\n" +
		dimStyle.Render("TOTP code:  ") + strings.Join(digits, " ")
	if m.busy {
		v += "\n\n" + accentStyle.Render("⟳ verifying...")
	}
	return tea.NewView(panel("2fa", v, 46))
}
