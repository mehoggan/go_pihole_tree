// Package data reads the per-day, per-client domain counts written by the
// grafana_pihole_tree collector (its domain_segments and clients tables) and
// turns them into one domain tree per client per top-level domain, summed
// over a range of days.
//
// The database is opened read-only; this package never talks to a Pi-hole.
package data

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// Node is one domain-path segment, e.g. "example" in example.com.
type Node struct {
	Path     string // full path so far, e.g. "example.com"
	Label    string // this segment, e.g. "example"
	Depth    int    // 0 = TLD
	Hits     int    // queries at or under this path
	Blocked  int    // subset of Hits blocked by any Pi-hole list
	Flagged  int    // subset of Hits blocked by the flagged-content list (risky_hits)
	Children []*Node

	// Listed marks a domain on the flagged-content list as it is now (the
	// collector's flag_domains), or under one. Slipped counts queries at or
	// under this path to listed domains that were NOT blocked: adult sites
	// that got through, e.g. before the list covered them.
	Listed  bool
	Slipped int

	// More > 0 marks a synthetic "+N more" node standing in for N pruned
	// children; its Hits is their combined hits.
	More int
}

// Leaf reports whether n has no children.
func (n *Node) Leaf() bool { return len(n.Children) == 0 }

// FlaggedDirectly reports whether n was itself the target of flagged
// queries, rather than only being an ancestor of a flagged domain.
func (n *Node) FlaggedDirectly() bool {
	if n.Flagged == 0 || n.More > 0 {
		return false
	}
	sum := 0
	for _, c := range n.Children {
		sum += c.Flagged
	}
	return n.Flagged > sum
}

// Range is an inclusive span of calendar days, as YYYY-MM-DD strings (the
// collector's day column).
type Range struct{ From, To string }

// Client is one device the Pi-holes have seen in the kept history.
type Client struct {
	IP      string
	Name    string
	Hits    int    // queries in the selected range
	Flagged int    // flagged queries in the selected range
	Slipped int    // queries to listed domains that weren't blocked, in the range
	LastDay string // most recent day with any queries (any range)
}

// DayCount is one day's query total for a client.
type DayCount struct {
	Day  string
	Hits int
}

// Label formats Day as e.g. "Sun Nov 22".
func (d DayCount) Label() string {
	t, err := time.Parse("2006-01-02", d.Day)
	if err != nil {
		return d.Day
	}
	return t.Format("Mon Jan 2")
}

// SlipRow is one listed domain that got through: its unblocked queries and
// the days they happened.
type SlipRow struct {
	Path    string
	Queries int
	Days    []string
}

// DaysLabel lists the days as e.g. "Sun Nov 22, Tue Nov 24".
func (r SlipRow) DaysLabel() string {
	out := make([]string, len(r.Days))
	for i, d := range r.Days {
		out[i] = DayCount{Day: d}.Label()
	}
	return strings.Join(out, ", ")
}

// Store reads the collector's SQLite database.
type Store struct {
	db       *sql.DB
	hasFlags bool // flag_domains exists (collectors before it don't write one)
}

// Open opens path read-only.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite3", "file:"+path+"?mode=ro&_busy_timeout=5000")
	if err != nil {
		return nil, err
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'flag_domains'`).Scan(&n); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, hasFlags: n > 0}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Clients returns every client in the database, whether or not it has
// queries in r: busiest in r first, then the rest by most recently seen.
// Counts are summed across Pi-holes (the collector's "source" column).
func (s *Store) Clients(r Range) ([]Client, error) {
	rows, err := s.db.Query(`
		SELECT d.client_ip, COALESCE(c.name, ''),
			SUM(CASE WHEN d.day BETWEEN ?1 AND ?2 THEN d.hits ELSE 0 END),
			SUM(CASE WHEN d.day BETWEEN ?1 AND ?2 THEN d.risky_hits ELSE 0 END),
			MAX(d.day)
		FROM domain_segments d LEFT JOIN clients c ON c.ip = d.client_ip
		WHERE d.depth = 0
		GROUP BY d.client_ip
		ORDER BY 3 DESC, 5 DESC, d.client_ip`, r.From, r.To)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Client
	for rows.Next() {
		var c Client
		if err := rows.Scan(&c.IP, &c.Name, &c.Hits, &c.Flagged, &c.LastDay); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slipped, err := s.slippedByClient(r)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Slipped = slipped[out[i].IP]
	}
	return out, nil
}

// slippedByClient sums, per client, the unblocked queries in r to listed
// domains. Rows are cumulative up the tree, so only the topmost listed path
// of each branch is counted.
func (s *Store) slippedByClient(r Range) (map[string]int, error) {
	out := map[string]int{}
	if !s.hasFlags {
		return out, nil
	}
	rows, err := s.db.Query(`
		SELECT d.client_ip, d.path, SUM(d.hits - d.blocked_hits)
		FROM domain_segments d JOIN flag_domains f ON f.domain = d.path
		WHERE d.day BETWEEN ? AND ?
		GROUP BY d.client_ip, d.path`, r.From, r.To)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byClient := map[string]map[string]int{}
	for rows.Next() {
		var ip, path string
		var n int
		if err := rows.Scan(&ip, &path, &n); err != nil {
			return nil, err
		}
		if byClient[ip] == nil {
			byClient[ip] = map[string]int{}
		}
		byClient[ip][path] = n
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for ip, paths := range byClient {
		for p, n := range paths {
			if !hasListedAncestor(p, paths) {
				out[ip] += n
			}
		}
	}
	return out, nil
}

// hasListedAncestor reports whether a proper parent domain of path is in set.
func hasListedAncestor(path string, set map[string]int) bool {
	for p := path; ; {
		i := strings.IndexByte(p, '.')
		if i < 0 {
			return false
		}
		p = p[i+1:]
		if _, ok := set[p]; ok {
			return true
		}
	}
}

// listedPaths returns the paths queried by ip in r that are on the list.
func (s *Store) listedPaths(ip string, r Range) (map[string]bool, error) {
	out := map[string]bool{}
	if !s.hasFlags {
		return out, nil
	}
	rows, err := s.db.Query(`
		SELECT DISTINCT d.path FROM domain_segments d JOIN flag_domains f ON f.domain = d.path
		WHERE d.client_ip = ? AND d.day BETWEEN ? AND ?`, ip, r.From, r.To)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out[p] = true
	}
	return out, rows.Err()
}

// SlippedDays returns, for each listed path ip queried in r without every
// query being blocked, the days (oldest first) that happened.
func (s *Store) SlippedDays(ip string, r Range) (map[string][]string, error) {
	out := map[string][]string{}
	if !s.hasFlags {
		return out, nil
	}
	rows, err := s.db.Query(`
		SELECT d.path, d.day FROM domain_segments d JOIN flag_domains f ON f.domain = d.path
		WHERE d.client_ip = ? AND d.day BETWEEN ? AND ?
		GROUP BY d.path, d.day HAVING SUM(d.hits) > SUM(d.blocked_hits)
		ORDER BY d.day`, ip, r.From, r.To)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p, d string
		if err := rows.Scan(&p, &d); err != nil {
			return nil, err
		}
		out[p] = append(out[p], d)
	}
	return out, rows.Err()
}

// markSlipped sets Listed and Slipped on n's tree from the listed paths.
func markSlipped(n *Node, listed map[string]bool, inherited bool) {
	n.Listed = inherited || listed[n.Path]
	if n.Listed {
		n.Slipped = n.Hits - n.Blocked
	} else {
		n.Slipped = 0
	}
	sum := 0
	for _, c := range n.Children {
		markSlipped(c, listed, n.Listed)
		sum += c.Slipped
	}
	if !n.Listed {
		n.Slipped = sum
	}
}

// Days returns the oldest and newest days in the database ("" if empty).
func (s *Store) Days() (oldest, newest string, err error) {
	var o, n sql.NullString
	err = s.db.QueryRow(`SELECT MIN(day), MAX(day) FROM domain_segments`).Scan(&o, &n)
	return o.String, n.String, err
}

// ClientDays returns ip's query total for each day it has any, newest first.
func (s *Store) ClientDays(ip string) ([]DayCount, error) {
	rows, err := s.db.Query(`
		SELECT day, SUM(hits) FROM domain_segments
		WHERE client_ip = ? AND depth = 0
		GROUP BY day ORDER BY day DESC`, ip)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DayCount
	for rows.Next() {
		var d DayCount
		if err := rows.Scan(&d.Day, &d.Hits); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Forest returns one tree per TLD for client ip over the days in r,
// busiest TLD first.
func (s *Store) Forest(ip string, r Range) ([]*Node, error) {
	rows, err := s.db.Query(`
		SELECT path, COALESCE(parent, ''), segment, depth, SUM(hits), SUM(blocked_hits), SUM(risky_hits)
		FROM domain_segments WHERE client_ip = ? AND day BETWEEN ? AND ?
		GROUP BY path, parent, segment, depth
		ORDER BY depth`, ip, r.From, r.To)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byPath := map[string]*Node{}
	var roots []*Node
	for rows.Next() {
		var n Node
		var parent string
		if err := rows.Scan(&n.Path, &parent, &n.Label, &n.Depth, &n.Hits, &n.Blocked, &n.Flagged); err != nil {
			return nil, err
		}
		node := &n
		byPath[n.Path] = node
		if n.Depth == 0 {
			roots = append(roots, node)
			continue
		}
		p := byPath[parent]
		if p == nil {
			return nil, fmt.Errorf("path %q: parent %q missing", n.Path, parent)
		}
		p.Children = append(p.Children, node)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	listed, err := s.listedPaths(ip, r)
	if err != nil {
		return nil, err
	}
	for _, root := range roots {
		sortTree(root)
		markSlipped(root, listed, false)
	}
	sort.SliceStable(roots, func(i, j int) bool { return roots[i].Hits > roots[j].Hits })
	return roots, nil
}

func sortTree(n *Node) {
	sort.SliceStable(n.Children, func(i, j int) bool {
		if n.Children[i].Hits != n.Children[j].Hits {
			return n.Children[i].Hits > n.Children[j].Hits
		}
		return n.Children[i].Label < n.Children[j].Label
	})
	for _, c := range n.Children {
		sortTree(c)
	}
}

// Prune returns a copy of root keeping at most about maxNodes real nodes.
// Flagged nodes (and their ancestors) are kept first, busiest first; the
// remaining budget goes to the busiest other nodes. Each kept node whose
// children were partly dropped gets one synthetic "+N more" child.
func Prune(root *Node, maxNodes int) *Node {
	var all []*Node
	parent := map[*Node]*Node{}
	var walk func(n *Node)
	walk = func(n *Node) {
		all = append(all, n)
		for _, c := range n.Children {
			parent[c] = n
			walk(c)
		}
	}
	walk(root)

	keep := map[*Node]bool{}
	add := func(n *Node) {
		for ; n != nil && !keep[n]; n = parent[n] {
			keep[n] = true
		}
	}
	add(root)

	byPriority := make([]*Node, len(all))
	copy(byPriority, all)
	sort.SliceStable(byPriority, func(i, j int) bool {
		a, b := byPriority[i], byPriority[j]
		if (a.Flagged > 0) != (b.Flagged > 0) {
			return a.Flagged > 0
		}
		if a.Flagged != b.Flagged {
			return a.Flagged > b.Flagged
		}
		if (a.Slipped > 0) != (b.Slipped > 0) {
			return a.Slipped > 0
		}
		if a.Slipped != b.Slipped {
			return a.Slipped > b.Slipped
		}
		if a.Hits != b.Hits {
			return a.Hits > b.Hits
		}
		return a.Depth < b.Depth
	})
	for _, n := range byPriority {
		if len(keep) >= maxNodes {
			break
		}
		add(n)
	}

	var cp func(n *Node) *Node
	cp = func(n *Node) *Node {
		out := *n
		out.Children = nil
		dropped, droppedHits, droppedSlipped := 0, 0, 0
		for _, c := range n.Children {
			if keep[c] {
				out.Children = append(out.Children, cp(c))
			} else {
				dropped++
				droppedHits += c.Hits
				droppedSlipped += c.Slipped
			}
		}
		if dropped > 0 {
			out.Children = append(out.Children, &Node{
				Path:    n.Path + "/+more",
				Label:   fmt.Sprintf("+%d more", dropped),
				Depth:   n.Depth + 1,
				Hits:    droppedHits,
				More:    dropped,
				Slipped: droppedSlipped,
			})
		}
		return &out
	}
	return cp(root)
}

// Count returns the number of nodes in the tree rooted at n.
func Count(n *Node) int {
	c := 1
	for _, ch := range n.Children {
		c += Count(ch)
	}
	return c
}

// SlippedDirectly reports whether n is a listed domain some of whose
// queries got through.
func (n *Node) SlippedDirectly() bool { return n.Listed && n.Slipped > 0 && n.More == 0 }

// SlippedDomains returns the topmost listed nodes with unblocked queries
// (e.g. xvideos-cdn.com, not each of its subdomains), most first.
func SlippedDomains(root *Node) []*Node {
	var out []*Node
	var walk func(n *Node)
	walk = func(n *Node) {
		if n.SlippedDirectly() {
			out = append(out, n)
			return
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(root)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Slipped > out[j].Slipped })
	return out
}

// FlaggedDomains returns every node in the tree that was itself the target
// of flagged queries, most flagged first.
func FlaggedDomains(root *Node) []*Node {
	var out []*Node
	var walk func(n *Node)
	walk = func(n *Node) {
		if n.FlaggedDirectly() {
			out = append(out, n)
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(root)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Flagged > out[j].Flagged })
	return out
}
