package tui

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
)

type totpModel struct {
	code   string
	busy   bool
	err    error
	submit func(code string) tea.Cmd
}

func (m totpModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case errMsg:
		m.err = v.err
		m.busy = false
	case tea.KeyMsg:
		if m.busy {
			return m, nil
		}
		switch v.Type {
		case tea.KeyRunes:
			for _, r := range v.Runes {
				if r < '0' || r > '9' {
					return m, nil
				}
				if len(m.code) < 6 {
					m.code += string(r)
				}
			}
		case tea.KeyBackspace:
			m.code = trimLastRune(m.code)
		case tea.KeyEnter:
			if len(m.code) == 6 {
				m.busy = true
				return m, m.submitCmd()
			}
		}
	}
	return m, nil
}

func (m totpModel) submitCmd() tea.Cmd {
	if m.submit == nil {
		return fakeCmd()
	}
	return m.submit(m.code)
}

func (m totpModel) Init() tea.Cmd { return nil }

func (m totpModel) View() string {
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
	return panel("2fa", v, 46)
}
