package tui

import (
	"fmt"
	"sort"
	"strings"

	tea "charm.land/bubbletea/v2"
	"proton_vpn_tui/internal/api"
)

const serverListWindow = 20

type serverListModel struct {
	servers   []api.LogicalServer
	acct      api.VPNAccount
	width     int
	height    int
	index     int
	country   string
	query     string
	searching bool
	message   string
	// current is the connected server's name while a tunnel is up; selecting
	// then switches endpoints instead of opening a first connection.
	current string
	connect func(api.LogicalServer) tea.Cmd
}

func (m serverListModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if _, isErr := msg.(errMsg); isErr {
		m.message = ""
		return m, nil
	}
	if paste, ok := msg.(tea.PasteMsg); ok && m.searching {
		m.query += paste.Content
		m.index = 0
		return m, nil
	}
	key, ok := msg.(tea.KeyPressMsg)
	if !ok {
		return m, nil
	}
	if m.searching {
		return m.updateSearch(key)
	}
	list := m.filtered()
	switch {
	case key.String() == "/":
		m.searching = true
		m.message = ""
	case key.Code == tea.KeyUp || key.String() == "k":
		if m.index > 0 {
			m.index--
		}
	case key.Code == tea.KeyDown || key.String() == "j":
		if m.index < len(list)-1 {
			m.index++
		}
	case key.Code == tea.KeyEnter:
		if len(list) == 0 {
			return m, nil
		}
		selected := list[m.index]
		if selected.Tier > m.acct.MaxTier {
			m.message = "requires paid plan"
			return m, nil
		}
		if selected.Name == m.current {
			m.message = "already connected to " + selected.Name
			return m, nil
		}
		if m.current != "" {
			m.message = "switching to " + selected.Name + "..."
		} else {
			m.message = "connecting to " + selected.Name + "..."
		}
		if m.connect != nil {
			return m, m.connect(selected)
		}
	}
	return m, nil
}

// updateSearch handles keys while the search box is focused: printable runes
// build the query, Enter applies it, and Esc cancels (clearing the query).
func (m serverListModel) updateSearch(key tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch key.Code {
	case tea.KeyEsc:
		m.searching = false
		m.query = ""
	case tea.KeyEnter:
		m.searching = false
	case tea.KeyBackspace, tea.KeyDelete:
		if r := []rune(m.query); len(r) > 0 {
			m.query = string(r[:len(r)-1])
		}
	default:
		m.query += key.Text
	}
	// The filtered list changes on every keystroke; keep the cursor valid.
	m.index = 0
	return m, nil
}

// filtered returns the visible servers grouped by country: sorted by exit
// country first, then by load (and name) within each country.
func (m serverListModel) filtered() []api.LogicalServer {
	list := api.FilterServers(m.servers, api.Filter{Country: m.country, Query: m.query, MaxTier: 99})
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].ExitCountry != list[j].ExitCountry {
			return list[i].ExitCountry < list[j].ExitCountry
		}
		if list[i].Load != list[j].Load {
			return list[i].Load < list[j].Load
		}
		return list[i].Name < list[j].Name
	})
	return list
}

func (m serverListModel) Init() tea.Cmd { return nil }

// visibleRows derives the list window from the terminal height, falling back
// to a fixed window when the size is unknown (e.g. in tests).
func (m serverListModel) visibleRows() int {
	if m.height <= 0 {
		return serverListWindow
	}
	rows := m.height - 12
	if rows < 5 {
		rows = 5
	}
	return rows
}

func (m serverListModel) View() tea.View {
	w := m.width
	if w <= 0 {
		w = 84
	}
	inner := w - 4
	list := m.filtered()
	var lines []string
	switch {
	case m.searching:
		lines = append(lines, keyStyle.Render("/ ")+m.query+accentStyle.Render("█"))
	case m.query != "":
		lines = append(lines, dimStyle.Render("filter: ")+m.query)
	default:
		lines = append(lines, dimStyle.Render("press / to search"))
	}
	lines = append(lines, "")
	if len(list) == 0 {
		if len(m.servers) == 0 {
			lines = append(lines, dimStyle.Render("loading servers..."))
		} else {
			lines = append(lines, dimStyle.Render("no servers match"))
		}
	}
	window := m.visibleRows()
	start := 0
	if m.index >= window {
		start = m.index - window + 1
	}
	end := start + window
	if end > len(list) {
		end = len(list)
	}
	for i := start; i < end; i++ {
		s := list[i]
		// A country header opens the window and every country change, so the
		// flat list reads as grouped sections.
		if i == start || s.ExitCountry != list[i-1].ExitCountry {
			fill := inner - len(s.ExitCountry) - 4
			if fill < 0 {
				fill = 0
			}
			lines = append(lines, borderStyle.Render("┄┄ ")+titleStyle.Render(s.ExitCountry)+borderStyle.Render(" "+strings.Repeat("┄", fill)))
		}
		lines = append(lines, m.rowView(s, i == m.index))
	}
	if m.message != "" {
		lines = append(lines, "", accentStyle.Render(m.message))
	}
	title := fmt.Sprintf("servers %d", len(list))
	if len(list) > 0 {
		title = fmt.Sprintf("servers %d/%d", m.index+1, len(list))
	}
	return tea.NewView(panel(title, strings.Join(lines, "\n"), w))
}

// rowView renders one server line: cursor, name, city, a btop-style load
// meter, and any paid/connected markers.
func (m serverListModel) rowView(s api.LogicalServer, selected bool) string {
	cursor := "  "
	name := fmt.Sprintf("%-10s", s.Name)
	city := fmt.Sprintf("%-16.16s", s.City)
	if selected {
		cursor = keyStyle.Render("▶ ")
		name = selStyle.Render(name)
		city = selStyle.Render(city)
	} else {
		city = dimStyle.Render(city)
	}
	row := cursor + name + " " + city + " " + meterBar(s.Load, 14) + fmt.Sprintf(" %3d%%", s.Load)
	if s.Tier > m.acct.MaxTier {
		row += dimStyle.Render(" [paid]")
	}
	if s.Name == m.current {
		row += goodStyle.Render(" [connected]")
	}
	return row
}
