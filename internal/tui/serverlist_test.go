package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"proton_vpn_tui/internal/api"
)

func sampleServers() []api.LogicalServer {
	return []api.LogicalServer{
		{Name: "US#1", ExitCountry: "US", City: "New York", Load: 40, Status: 1},
		{Name: "DE#2", ExitCountry: "DE", City: "Berlin", Load: 55, Status: 1},
		{Name: "DE#1", ExitCountry: "DE", City: "Berlin", Load: 10, Status: 1},
	}
}

func TestServerList_GroupsByCountry(t *testing.T) {
	m := serverListModel{servers: sampleServers()}
	list := m.filtered()
	// DE before US (alphabetical), and within DE the lower load first.
	got := []string{list[0].Name, list[1].Name, list[2].Name}
	want := []string{"DE#1", "DE#2", "US#1"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order = %v, want %v", got, want)
		}
	}
	view := ansi.Strip(m.View().Content)
	// Country group headers render as "┄┄ DE ┄┄…" rules inside the panel.
	if !strings.Contains(view, "┄ DE ┄") || !strings.Contains(view, "┄ US ┄") {
		t.Fatalf("view missing country headers:\n%s", view)
	}
	if strings.Index(view, "DE") > strings.Index(view, "US") {
		t.Fatalf("DE group should render before US:\n%s", view)
	}
}

func TestServerList_SearchFiltersByQuery(t *testing.T) {
	m := serverListModel{servers: sampleServers()}
	// Enter search mode.
	model, _ := m.Update(tea.KeyPressMsg{Code: '/', Text: "/"})
	m = model.(serverListModel)
	if !m.searching {
		t.Fatal("expected search mode after '/'")
	}
	// Type "berlin".
	for _, r := range "berlin" {
		model, _ = m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
		m = model.(serverListModel)
	}
	list := m.filtered()
	if len(list) != 2 {
		t.Fatalf("filtered = %d servers, want 2 (both Berlin)", len(list))
	}
	for _, s := range list {
		if s.ExitCountry != "DE" {
			t.Fatalf("unexpected server %q in results", s.Name)
		}
	}
	// Enter applies and leaves search mode, keeping the query.
	model, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = model.(serverListModel)
	if m.searching || m.query != "berlin" {
		t.Fatalf("after enter: searching=%v query=%q", m.searching, m.query)
	}
	// Esc clears the query and exits search.
	m.searching = true
	model, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	m = model.(serverListModel)
	if m.searching || m.query != "" {
		t.Fatalf("after esc: searching=%v query=%q", m.searching, m.query)
	}
}

func TestServerList_BackspaceEditsQuery(t *testing.T) {
	m := serverListModel{servers: sampleServers(), searching: true, query: "berlin"}
	model, _ := m.Update(tea.KeyPressMsg{Code: tea.KeyBackspace})
	m = model.(serverListModel)
	if m.query != "berli" {
		t.Fatalf("query = %q, want %q", m.query, "berli")
	}
}
