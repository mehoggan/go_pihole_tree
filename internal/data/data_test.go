package data

import (
	"database/sql"
	"path/filepath"
	"testing"
)

// schema mirrors the collector's (grafana_pihole_tree internal/store).
const schema = `
CREATE TABLE domain_segments (source TEXT, client_ip TEXT, full_domain TEXT, segment TEXT, depth INTEGER,
  parent TEXT, path TEXT, hits INTEGER, blocked_hits INTEGER, risky_hits INTEGER, updated_at TIMESTAMP,
  PRIMARY KEY (source, client_ip, path));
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
		src, ip, seg, parent, path  string
		depth, hits, blocked, risky int
	}
	rows := []row{
		{"pi1", "10.0.0.5", "com", "", "com", 0, 10, 3, 3},
		{"pi1", "10.0.0.5", "bad", "com", "bad.com", 1, 3, 3, 3},
		{"pi1", "10.0.0.5", "www", "bad.com", "www.bad.com", 2, 3, 3, 3},
		{"pi1", "10.0.0.5", "good", "com", "good.com", 1, 7, 0, 0},
		{"pi2", "10.0.0.5", "com", "", "com", 0, 2, 0, 0},
		{"pi2", "10.0.0.5", "good", "com", "good.com", 1, 2, 0, 0},
		{"pi1", "10.0.0.5", "net", "", "net", 0, 1, 0, 0},
		{"pi1", "10.0.0.5", "x", "net", "x.net", 1, 1, 0, 0},
		{"pi1", "10.0.0.9", "org", "", "org", 0, 50, 0, 0},
	}
	for _, r := range rows {
		var parent any
		if r.parent != "" {
			parent = r.parent
		}
		if _, err := db.Exec(`INSERT INTO domain_segments VALUES (?,?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)`,
			r.src, r.ip, r.path, r.seg, r.depth, parent, r.path, r.hits, r.blocked, r.risky); err != nil {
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

	clients, err := st.Clients()
	if err != nil {
		t.Fatal(err)
	}
	if len(clients) != 2 || clients[0].IP != "10.0.0.9" || clients[1].Hits != 13 || clients[1].Name != "laptop.lan" || clients[1].Flagged != 3 {
		t.Fatalf("clients = %+v", clients)
	}

	forest, err := st.Forest("10.0.0.5")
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
