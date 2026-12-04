package tui

import (
	"fmt"
	"sort"
	"strings"

	tea "charm.land/bubbletea/v2"
	"proton_vpn_tui/internal/profile"
)

const profileListWindow = 20

type profileListModel struct {
	profiles      []profile.Profile
	index         int
	width, height int
	current       string
	message       string
	connect       func(profile.Profile) tea.Cmd
}

func (m profileListModel) Init() tea.Cmd { return nil }

func (m profileListModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if _, isErr := msg.(errMsg); isErr {
		m.message = ""
		return m, nil
	}
	key, ok := msg.(tea.KeyPressMsg)
	if !ok {
		return m, nil
	}
	profiles := m.ordered()
	if len(profiles) == 0 {
		m.index = 0
	} else if m.index >= len(profiles) {
		m.index = len(profiles) - 1
	}
	switch {
	case key.Code == tea.KeyUp || key.String() == "k":
		if m.index > 0 {
			m.index--
		}
	case key.Code == tea.KeyDown || key.String() == "j":
		if m.index < len(profiles)-1 {
			m.index++
		}
	case key.String() == "i":
		return m, func() tea.Msg { return importAnotherMsg{} }
	case key.String() == "m":
		return m, func() tea.Msg { return chooseMethodMsg{} }
	case key.Code == tea.KeyEnter:
		if len(profiles) == 0 {
			return m, nil
		}
		selected := profiles[m.index]
		if selected.Name == m.current {
			m.message = "already connected to " + selected.Name
			return m, nil
		}
		m.message = "connecting to " + selected.Name + "..."
		if m.connect != nil {
			return m, m.connect(selected)
		}
	}
	return m, nil
}

func (m profileListModel) ordered() []profile.Profile {
	profiles := append([]profile.Profile(nil), m.profiles...)
	sort.SliceStable(profiles, func(i, j int) bool {
		return profiles[i].Name < profiles[j].Name
	})
	return profiles
}

func (m profileListModel) visibleRows() int {
	if m.height <= 0 {
		return profileListWindow
	}
	rows := m.height - 10
	if rows < 5 {
		rows = 5
	}
	return rows
}

func (m profileListModel) View() tea.View {
	w := m.width
	if w <= 0 {
		w = 84
	}
	profiles := m.ordered()
	lines := []string{dimStyle.Render("Saved WireGuard profiles"), ""}
	if len(profiles) == 0 {
		lines = append(lines, dimStyle.Render("no imported profiles"))
	}
	index := m.index
	if len(profiles) > 0 && index >= len(profiles) {
		index = len(profiles) - 1
	}
	window := m.visibleRows()
	start := 0
	if index >= window {
		start = index - window + 1
	}
	end := start + window
	if end > len(profiles) {
		end = len(profiles)
	}
	for i := start; i < end; i++ {
		lines = append(lines, m.rowView(profiles[i], i == index))
	}
	if m.message != "" {
		lines = append(lines, "", accentStyle.Render(m.message))
	}
	title := fmt.Sprintf("profiles %d", len(profiles))
	if len(profiles) > 0 {
		title = fmt.Sprintf("profiles %d/%d", index+1, len(profiles))
	}
	return tea.NewView(panel(title, strings.Join(lines, "\n"), w))
}

func (m profileListModel) rowView(p profile.Profile, selected bool) string {
	cursor := "  "
	name := p.Name
	endpoint := p.Config.Endpoint
	if selected {
		cursor = keyStyle.Render("▶ ")
		name = selStyle.Render(name)
		endpoint = selStyle.Render(endpoint)
	} else {
		endpoint = dimStyle.Render(endpoint)
	}
	row := cursor + name + "  " + endpoint
	if p.Name == m.current {
		row += goodStyle.Render(" [connected]")
	}
	return row
}
