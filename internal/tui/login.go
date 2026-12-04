package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
)

type loginModel struct {
	username string
	password string
	focus    int // 0 = username, 1 = password
	busy     bool
	err      error
	submit   func(username, password string) tea.Cmd
}

func (m loginModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case errMsg:
		m.err = v.err
		m.busy = false
	case tea.PasteMsg:
		if !m.busy {
			if m.focus == 0 {
				m.username += v.Content
			} else {
				m.password += v.Content
			}
		}
	case tea.KeyPressMsg:
		if m.busy {
			return m, nil
		}
		switch v.Code {
		case tea.KeyBackspace:
			if m.focus == 0 {
				m.username = trimLastRune(m.username)
			} else {
				m.password = trimLastRune(m.password)
			}
		case tea.KeyTab, tea.KeyUp, tea.KeyDown:
			m.focus = 1 - m.focus
		case tea.KeyEnter:
			if m.username != "" && m.password != "" {
				m.busy = true
				return m, m.submitCmd()
			}
			m.focus = 1
		default:
			if m.focus == 0 {
				m.username += v.Text
			} else {
				m.password += v.Text
			}
		}
	}
	return m, nil
}

func (m loginModel) submitCmd() tea.Cmd {
	if m.submit == nil {
		return fakeCmd()
	}
	return m.submit(m.username, m.password)
}

func trimLastRune(s string) string {
	r := []rune(s)
	if len(r) == 0 {
		return s
	}
	return string(r[:len(r)-1])
}

func (m loginModel) Init() tea.Cmd { return nil }

func (m loginModel) View() tea.View {
	field := func(i int, label, value string) string {
		cursor := "  "
		lbl := dimStyle.Render(label)
		if m.focus == i {
			cursor = keyStyle.Render("▶ ")
			lbl = accentStyle.Render(label)
			value += accentStyle.Render("█")
		}
		return cursor + lbl + value
	}
	var b strings.Builder
	b.WriteString(titleStyle.Render("Proton VPN") + "\n\n")
	b.WriteString(dimStyle.Render("Advanced / unofficial Proton API sign-in") + "\n\n")
	b.WriteString(field(0, "Username: ", m.username) + "\n")
	b.WriteString(field(1, "Password: ", strings.Repeat("•", len([]rune(m.password)))))
	if m.busy {
		b.WriteString("\n\n" + accentStyle.Render("⟳ signing in..."))
	}
	return tea.NewView(panel("login", b.String(), 46))
}
