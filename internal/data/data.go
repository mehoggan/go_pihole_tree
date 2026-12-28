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

// Store reads the collector's SQLite database.
type Store struct{ db *sql.DB }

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
	return &Store{db: db}, nil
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
	return out, rows.Err()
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
	for _, r := range roots {
		sortTree(r)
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
		dropped, droppedHits := 0, 0
		for _, c := range n.Children {
			if keep[c] {
				out.Children = append(out.Children, cp(c))
			} else {
				dropped++
				droppedHits += c.Hits
			}
		}
		if dropped > 0 {
			out.Children = append(out.Children, &Node{
				Path:  n.Path + "/+more",
				Label: fmt.Sprintf("+%d more", dropped),
				Depth: n.Depth + 1,
				Hits:  droppedHits,
				More:  dropped,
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

// MinBucketSeconds is the narrowest bucket Activity can report: the
// collector's own client_interval_hits granularity. A wider bucket must be
// a whole multiple of it.
const MinBucketSeconds = 15 * 60

// Interval is one bucketSecs-wide time window's per-client hit counts,
// summed across Pi-holes. Hits is nil (not empty) for a window no client
// had any traffic in.
type Interval struct {
	Start time.Time
	Hits  map[string]int // client_ip -> hits
}

// Label formats Start as e.g. "Mon Jan 2 3:04 PM".
func (b Interval) Label() string { return b.Start.Format("Mon Jan 2 3:04 PM") }

// ActivitySeries names one bar-chart series: a client IP (and its name, if
// known) and its total hits across Activity's buckets, busiest first.
type ActivitySeries struct {
	IP   string
	Name string
	Hits int
}

// Activity buckets client_interval_hits into bucketSecs-wide windows
// spanning r (whose days are in loc, matching the collector's TZ_NAME),
// oldest first -- including windows with no traffic at all, so gaps are
// visible rather than compressed away. bucketSecs must be a positive
// multiple of MinBucketSeconds. It also returns every client with any
// traffic in r, busiest first, for a stable series order/legend.
func (s *Store) Activity(r Range, bucketSecs int64, loc *time.Location) ([]Interval, []ActivitySeries, error) {
	if bucketSecs <= 0 || bucketSecs%MinBucketSeconds != 0 {
		return nil, nil, fmt.Errorf("bucketSecs %d must be a positive multiple of %d", bucketSecs, MinBucketSeconds)
	}
	from, err := time.ParseInLocation("2006-01-02", r.From, loc)
	if err != nil {
		return nil, nil, fmt.Errorf("bad from %q: %w", r.From, err)
	}
	to, err := time.ParseInLocation("2006-01-02", r.To, loc)
	if err != nil {
		return nil, nil, fmt.Errorf("bad to %q: %w", r.To, err)
	}
	to = to.AddDate(0, 0, 1) // exclusive end of day

	rows, err := s.db.Query(`
		SELECT d.client_ip, COALESCE(c.name, ''), d.interval_ts, d.hits
		FROM client_interval_hits d LEFT JOIN clients c ON c.ip = d.client_ip
		WHERE d.interval_ts >= ? AND d.interval_ts < ?`, from.Unix(), to.Unix())
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	names := map[string]string{}
	totals := map[string]int{}
	byBucket := map[int64]map[string]int{}
	for rows.Next() {
		var ip, name string
		var ts int64
		var hits int
		if err := rows.Scan(&ip, &name, &ts, &hits); err != nil {
			return nil, nil, err
		}
		// Align to the range's local midnight, as the windows below are: not
		// every width divides the zone's UTC offset (45 min doesn't, in EST).
		b := ts - (ts-from.Unix())%bucketSecs
		if byBucket[b] == nil {
			byBucket[b] = map[string]int{}
		}
		byBucket[b][ip] += hits
		totals[ip] += hits
		if name != "" {
			names[ip] = name
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}

	var buckets []Interval
	for t := from.Unix(); t < to.Unix(); t += bucketSecs {
		buckets = append(buckets, Interval{Start: time.Unix(t, 0).In(loc), Hits: byBucket[t]})
	}

	series := make([]ActivitySeries, 0, len(totals))
	for ip, hits := range totals {
		series = append(series, ActivitySeries{IP: ip, Name: names[ip], Hits: hits})
	}
	sort.SliceStable(series, func(i, j int) bool {
		if series[i].Hits != series[j].Hits {
			return series[i].Hits > series[j].Hits
		}
		return series[i].IP < series[j].IP
	})
	return buckets, series, nil
}

// GroupSeries caps series (already busiest-first, as Activity returns it)
// to at most max entries, folding the rest into one trailing "Other" entry
// (IP "") so a chart never has to invent a color for a 9th-or-later
// device. A list already at or under max is returned unchanged.
func GroupSeries(series []ActivitySeries, max int) []ActivitySeries {
	if max < 1 || len(series) <= max {
		return series
	}
	kept := append([]ActivitySeries{}, series[:max-1]...)
	other := ActivitySeries{Name: "Other"}
	for _, s := range series[max-1:] {
		other.Hits += s.Hits
	}
	return append(kept, other)
}

// SlotHits returns, for one Interval, the hit count for each entry of
// series (aligned by index): a client's hits go to its own entry, or into
// the "Other" entry (IP "") if series was capped with GroupSeries and the
// client didn't make the cut; 0 if neither is present.
func (b Interval) SlotHits(series []ActivitySeries) []int {
	out := make([]int, len(series))
	slot := map[string]int{}
	other := -1
	for i, s := range series {
		if s.IP == "" {
			other = i
			continue
		}
		slot[s.IP] = i
	}
	for ip, hits := range b.Hits {
		if i, ok := slot[ip]; ok {
			out[i] += hits
		} else if other >= 0 {
			out[other] += hits
		}
	}
	return out
}

// OtherIPs returns the IPs GroupSeries(series, max) would fold into its
// synthetic "Other" entry: empty unless series has more than max entries.
func OtherIPs(series []ActivitySeries, max int) []string {
	if max < 1 || len(series) <= max {
		return nil
	}
	out := make([]string, 0, len(series)-(max-1))
	for _, s := range series[max-1:] {
		out = append(out, s.IP)
	}
	return out
}

// QueryRow is one domain looked up by one or more clients within an
// Activity bucket, busiest first.
type QueryRow struct {
	Domain  string
	Hits    int
	Blocked int // subset of Hits Pi-hole blocked
}

// IntervalQueries returns every domain any of ips looked up in the
// bucketSecs-wide window starting at ts (Unix seconds, UTC -- an
// Interval.Start converted back with .Unix()), busiest first. Empty ips
// returns an empty result without touching the database.
func (s *Store) IntervalQueries(ips []string, ts, bucketSecs int64) ([]QueryRow, error) {
	if len(ips) == 0 {
		return nil, nil
	}
	placeholders := make([]string, len(ips))
	args := make([]any, 0, len(ips)+2)
	args = append(args, ts, ts+bucketSecs)
	for i, ip := range ips {
		placeholders[i] = "?"
		args = append(args, ip)
	}
	rows, err := s.db.Query(fmt.Sprintf(`
		SELECT domain, SUM(hits), SUM(blocked_hits) FROM client_interval_queries
		WHERE interval_ts >= ? AND interval_ts < ? AND client_ip IN (%s)
		GROUP BY domain ORDER BY SUM(hits) DESC, domain`, strings.Join(placeholders, ",")), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QueryRow
	for rows.Next() {
		var q QueryRow
		if err := rows.Scan(&q.Domain, &q.Hits, &q.Blocked); err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}
