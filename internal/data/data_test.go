package data

import (
	"database/sql"
	"path/filepath"
	"testing"
)

// schema mirrors the collector's (grafana_pihole_tree internal/store).
const schema = `
CREATE TABLE domain_segments (day TEXT, source TEXT, client_ip TEXT, full_domain TEXT, segment TEXT, depth INTEGER,
  parent TEXT, path TEXT, hits INTEGER, blocked_hits INTEGER, risky_hits INTEGER, updated_at TIMESTAMP,
  PRIMARY KEY (day, source, client_ip, path));
CREATE TABLE clients (ip TEXT PRIMARY KEY, name TEXT, last_seen TIMESTAMP);`

func seed(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tree.db")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	type row struct {
		day, src, ip, seg, parent, path string
		depth, hits, blocked, risky     int
	}
	rows := []row{
		{"2026-12-11", "pi1", "10.0.0.5", "com", "", "com", 0, 10, 3, 3},
		{"2026-12-11", "pi1", "10.0.0.5", "bad", "com", "bad.com", 1, 3, 3, 3},
		{"2026-12-11", "pi1", "10.0.0.5", "www", "bad.com", "www.bad.com", 2, 3, 3, 3},
		{"2026-12-11", "pi1", "10.0.0.5", "good", "com", "good.com", 1, 7, 0, 0},
		{"2026-12-11", "pi2", "10.0.0.5", "com", "", "com", 0, 2, 0, 0},
		{"2026-12-11", "pi2", "10.0.0.5", "good", "com", "good.com", 1, 2, 0, 0},
		{"2026-12-11", "pi1", "10.0.0.5", "net", "", "net", 0, 1, 0, 0},
		{"2026-12-11", "pi1", "10.0.0.5", "x", "net", "x.net", 1, 1, 0, 0},
		{"2026-12-11", "pi1", "10.0.0.9", "org", "", "org", 0, 50, 0, 0},
		// Another day: 10.0.0.5 adds one good.com; 10.0.0.7 is only seen here.
		{"2026-12-10", "pi1", "10.0.0.5", "com", "", "com", 0, 1, 0, 0},
		{"2026-12-10", "pi1", "10.0.0.5", "good", "com", "good.com", 1, 1, 0, 0},
		{"2026-12-09", "pi1", "10.0.0.7", "io", "", "io", 0, 4, 0, 0},
	}
	for _, r := range rows {
		var parent any
		if r.parent != "" {
			parent = r.parent
		}
		if _, err := db.Exec(`INSERT INTO domain_segments VALUES (?,?,?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)`,
			r.day, r.src, r.ip, r.path, r.seg, r.depth, parent, r.path, r.hits, r.blocked, r.risky); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO clients VALUES ('10.0.0.5','laptop.lan',CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestClientsAndForest(t *testing.T) {
	st, err := Open(seed(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	day := Range{From: "2026-12-11", To: "2026-12-11"}
	clients, err := st.Clients(day)
	if err != nil {
		t.Fatal(err)
	}
	// Every client is listed; one with nothing that day comes last, with 0.
	if len(clients) != 3 || clients[0].IP != "10.0.0.9" || clients[1].Hits != 13 || clients[1].Name != "laptop.lan" || clients[1].Flagged != 3 ||
		clients[2].IP != "10.0.0.7" || clients[2].Hits != 0 || clients[2].LastDay != "2026-12-09" {
		t.Fatalf("clients = %+v", clients)
	}

	forest, err := st.Forest("10.0.0.5", day)
	if err != nil {
		t.Fatal(err)
	}
	if len(forest) != 2 || forest[0].Label != "com" || forest[0].Hits != 12 {
		t.Fatalf("forest roots = %+v", forest)
	}
	com := forest[0]
	if com.Children[0].Label != "good" || com.Children[0].Hits != 9 {
		t.Errorf("children not merged across sources / sorted: %+v", com.Children[0])
	}
	flagged := FlaggedDomains(com)
	if len(flagged) != 1 || flagged[0].Path != "www.bad.com" {
		t.Errorf("FlaggedDomains = %v", flagged)
	}
	if com.FlaggedDirectly() || com.Children[1].FlaggedDirectly() {
		t.Error("ancestors of a flagged domain should not count as flagged directly")
	}
}

func TestRanges(t *testing.T) {
	st, err := Open(seed(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	two := Range{From: "2026-12-10", To: "2026-12-11"}
	forest, err := st.Forest("10.0.0.5", two)
	if err != nil {
		t.Fatal(err)
	}
	if forest[0].Hits != 13 || forest[0].Children[0].Hits != 10 {
		t.Errorf("two-day com = %d, good.com = %d; want 13 and 10", forest[0].Hits, forest[0].Children[0].Hits)
	}
	clients, _ := st.Clients(Range{From: "2026-12-09", To: "2026-12-09"})
	if clients[0].IP != "10.0.0.7" || clients[0].Hits != 4 {
		t.Errorf("Dec 9 busiest = %+v", clients[0])
	}
	empty, err := st.Forest("10.0.0.7", two)
	if err != nil || len(empty) != 0 {
		t.Errorf("forest outside the client's days = %v, %v", empty, err)
	}
	days, err := st.ClientDays("10.0.0.5")
	if err != nil || len(days) != 2 || days[0] != (DayCount{"2026-12-11", 13}) || days[1] != (DayCount{"2026-12-10", 1}) {
		t.Errorf("ClientDays = %+v, %v", days, err)
	}
	oldest, newest, err := st.Days()
	if err != nil || oldest != "2026-12-09" || newest != "2026-12-11" {
		t.Errorf("Days = %s %s %v", oldest, newest, err)
	}
}

func TestPrune_KeepsFlaggedAndAddsMore(t *testing.T) {
	root := &Node{Label: "com", Path: "com", Hits: 1000}
	for i := 0; i < 30; i++ {
		root.Children = append(root.Children, &Node{Label: "busy", Path: "busy", Depth: 1, Hits: 100 - i})
	}
	bad := &Node{Label: "bad", Path: "bad.com", Depth: 1, Hits: 1, Flagged: 1}
	root.Children = append(root.Children, bad)

	p := Prune(root, 10)
	var keptBad bool
	var more *Node
	for _, c := range p.Children {
		if c.Path == "bad.com" {
			keptBad = true
		}
		if c.More > 0 {
			more = c
		}
	}
	if !keptBad {
		t.Error("flagged node pruned")
	}
	if more == nil || more.More != 31-(Count(p)-2) {
		t.Errorf("more node = %+v (kept %d)", more, Count(p))
	}
	if Count(p) > 11 {
		t.Errorf("pruned tree has %d nodes, want <= 11", Count(p))
	}
}
