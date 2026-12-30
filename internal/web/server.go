// Package web serves the domain graphs. Today's graphs are pre-rendered into
// a Snapshot on a schedule (see Server.Refresh), so the default view costs
// nothing but a map lookup. Other date ranges are built on first view, one
// device at a time, and cached until the next refresh.
package web

import (
	"embed"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/mehoggan/go_pihole_tree/internal/access"
	"github.com/mehoggan/go_pihole_tree/internal/blocks"
	"github.com/mehoggan/go_pihole_tree/internal/data"
	"github.com/mehoggan/go_pihole_tree/internal/radial"
	"github.com/mehoggan/go_pihole_tree/internal/render"
)

//go:embed templates/*.html
var templateFS embed.FS

var tmpl = template.Must(template.ParseFS(templateFS, "templates/*.html"))

//go:embed static/favicon.svg
var faviconSVG []byte

//go:embed static/favicon.ico
var faviconICO []byte

// asset serves an embedded file. The icons only change with a new binary,
// so browsers may cache them for a day.
func asset(contentType string, body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(body)
	}
}

// Pane is one TLD's graph for one client.
type Pane struct {
	TLD      string
	Hits     int
	Flagged  int
	Shown    int // nodes drawn (after pruning)
	Total    int // nodes before pruning
	SVG      template.HTML
	Flaggeds []*data.Node // flagged domains in this pane
}

// Tab is one client. Its panes are rendered on first use (see
// Server.fill); Days is filled instead when the range has no queries.
type Tab struct {
	Client data.Client
	Panes  []Pane
	Days   []data.DayCount // days with queries, newest first; only when Panes is empty

	once sync.Once
	err  error
}

// DaySpan is the range from the oldest to the newest of t.Days.
func (t *Tab) DaySpan() data.Range {
	if len(t.Days) == 0 {
		return data.Range{}
	}
	return data.Range{From: t.Days[len(t.Days)-1].Day, To: t.Days[0].Day}
}

// Snapshot is every client's view of one date range.
type Snapshot struct {
	Range   data.Range
	Oldest  string // oldest day in the database, for the date picker
	Built   time.Time
	Tabs    []*Tab
	ByIP    map[string]*Tab
	Took    time.Duration
	Problem string // non-empty if the last refresh failed
}

// maxCachedRanges bounds the per-range snapshot cache between refreshes.
const maxCachedRanges = 16

// Server holds the latest snapshot.
type Server struct {
	DBPath       string
	MaxNodes     int // per pane
	RefreshEvery time.Duration
	Location     *time.Location
	Log          *slog.Logger

	// Both nil unless manual blocking is configured.
	Blocks *blocks.Manager
	Access *access.Verifier

	mu     sync.RWMutex
	snap   *Snapshot                // today, pre-rendered
	ranges map[data.Range]*Snapshot // other ranges, built on demand
}

// today returns the current calendar day in s.Location.
func (s *Server) today() time.Time {
	y, m, d := time.Now().In(s.Location).Date()
	return time.Date(y, m, d, 0, 0, 0, 0, s.Location)
}

func day(t time.Time) string { return t.Format(dayLayout) }

const dayLayout = "2006-01-02"

// Refresh rebuilds today's snapshot, rendering every client, and drops the
// cached other ranges. On failure the previous snapshot stays in place and
// the error is shown on the page.
func (s *Server) Refresh() {
	start := time.Now()
	t := day(s.today())
	snap, err := s.build(data.Range{From: t, To: t})
	if err == nil {
		for _, tab := range snap.Tabs {
			if err = s.fill(tab, snap.Range); err != nil {
				break
			}
		}
	}
	if err != nil {
		s.Log.Error("refresh failed", "err", err)
		s.mu.Lock()
		if s.snap == nil {
			s.snap = &Snapshot{ByIP: map[string]*Tab{}}
		}
		s.snap.Problem = err.Error()
		s.mu.Unlock()
		return
	}
	snap.Took = time.Since(start)
	panes := 0
	for _, t := range snap.Tabs {
		panes += len(t.Panes)
	}
	s.Log.Info("refreshed", "clients", len(snap.Tabs), "panes", panes, "took", snap.Took)
	s.mu.Lock()
	s.snap = snap
	s.ranges = nil
	s.mu.Unlock()
}

// build lists every client with its totals for r; panes come later.
func (s *Server) build(r data.Range) (*Snapshot, error) {
	st, err := data.Open(s.DBPath)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", s.DBPath, err)
	}
	defer st.Close()

	clients, err := st.Clients(r)
	if err != nil {
		return nil, fmt.Errorf("clients: %w", err)
	}
	oldest, _, err := st.Days()
	if err != nil {
		return nil, fmt.Errorf("days: %w", err)
	}
	snap := &Snapshot{Range: r, Oldest: oldest, Built: time.Now().In(s.Location), ByIP: map[string]*Tab{}}
	for _, c := range clients {
		tab := &Tab{Client: c}
		snap.Tabs = append(snap.Tabs, tab)
		snap.ByIP[c.IP] = tab
	}
	return snap, nil
}

// fill renders tab's panes for r, once.
func (s *Server) fill(tab *Tab, r data.Range) error {
	tab.once.Do(func() { tab.err = s.render(tab, r) })
	return tab.err
}

func (s *Server) render(tab *Tab, r data.Range) error {
	st, err := data.Open(s.DBPath)
	if err != nil {
		return fmt.Errorf("open %s: %w", s.DBPath, err)
	}
	defer st.Close()
	ip := tab.Client.IP
	if tab.Client.Hits == 0 {
		days, err := st.ClientDays(ip)
		if err != nil {
			return fmt.Errorf("days for %s: %w", ip, err)
		}
		tab.Days = days
		return nil
	}
	forest, err := st.Forest(ip, r)
	if err != nil {
		return fmt.Errorf("forest for %s: %w", ip, err)
	}
	opts := radial.DefaultOptions()
	for _, root := range forest {
		pruned := data.Prune(root, s.MaxNodes)
		l := radial.Compute(pruned, opts)
		if err := l.Verify(); err != nil {
			// Should be impossible by construction; log loudly rather
			// than hide the pane.
			s.Log.Error("layout not planar", "ip", ip, "tld", root.Label, "err", err)
		}
		tab.Panes = append(tab.Panes, Pane{
			TLD: root.Label, Hits: root.Hits, Flagged: root.Flagged,
			Shown: data.Count(pruned), Total: data.Count(root),
			SVG:      template.HTML(render.SVG(l)), //nolint:gosec // generated, all text escaped
			Flaggeds: data.FlaggedDomains(root),
		})
	}
	return nil
}

func (s *Server) current() *Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.snap == nil {
		return &Snapshot{ByIP: map[string]*Tab{}, Problem: "first refresh still running"}
	}
	return s.snap
}

// view returns the snapshot for r: today's pre-rendered one, or a cached
// or newly built one.
func (s *Server) view(r data.Range) (*Snapshot, error) {
	cur := s.current()
	if r == cur.Range || cur.Range == (data.Range{}) {
		return cur, nil
	}
	s.mu.RLock()
	snap := s.ranges[r]
	s.mu.RUnlock()
	if snap != nil {
		return snap, nil
	}
	start := time.Now()
	snap, err := s.build(r)
	if err != nil {
		return nil, err
	}
	snap.Took = time.Since(start)
	s.mu.Lock()
	if s.ranges == nil || len(s.ranges) >= maxCachedRanges {
		s.ranges = map[data.Range]*Snapshot{}
	}
	if prev := s.ranges[r]; prev != nil {
		snap = prev // built concurrently; keep one
	} else {
		s.ranges[r] = snap
	}
	s.mu.Unlock()
	return snap, nil
}

// errBadRange is a malformed from/to parameter.
type errBadRange string

func (e errBadRange) Error() string { return string(e) }

// quickPresets are the named date-range shortcuts offered everywhere a
// range picker appears, shared by viewOf (building the buttons) and
// resolveQuick (resolving one on a request): Today, Yesterday, Last 7
// days, Last 30 days.
var quickPresets = []struct {
	Label      string
	Token      string
	Days, Back int
}{
	{"Today", "today", 1, 0},
	{"Yesterday", "yesterday", 1, 1},
	{"Last 7 days", "7d", 7, 0},
	{"Last 30 days", "30d", 30, 0},
}

// resolveQuick resolves token against today (e.g. "7d" -> the 7 days
// ending today), and reports whether token is a known preset.
func resolveQuick(token string, today time.Time) (from, to string, ok bool) {
	for _, p := range quickPresets {
		if p.Token == token {
			to = day(today.AddDate(0, 0, -p.Back))
			from = day(today.AddDate(0, 0, -p.Back-p.Days+1))
			return from, to, true
		}
	}
	return "", "", false
}

// parseRange reads the selected range from q: "quick" (a quickPresets
// token, e.g. "7d") is resolved fresh against today on every call, so a
// bookmarked or auto-reloaded link to "Last 7 days" always means the 7
// days ending today -- not the 7 days ending whenever it was first
// clicked. Otherwise, explicit from/to (YYYY-MM-DD) are used verbatim:
// that's a deliberate fixed range, not a rolling one. Missing both means
// today; one alone means that single day. Explicit days are put in order
// and the end is capped at today. custom reports whether the range
// differs from plain today; quick echoes back a valid "quick" token (for
// links that need to keep it), or "" for an explicit/default range.
func (s *Server) parseRange(q url.Values) (r data.Range, custom bool, quick string, err error) {
	t := s.today()
	today := day(t)
	if tok := q.Get("quick"); tok != "" {
		from, to, ok := resolveQuick(tok, t)
		if !ok {
			return r, false, "", errBadRange(fmt.Sprintf("bad quick %q", tok))
		}
		return data.Range{From: from, To: to}, true, tok, nil
	}
	from, to := q.Get("from"), q.Get("to")
	if from == "" && to == "" {
		return data.Range{From: today, To: today}, false, "", nil
	}
	if from == "" {
		from = to
	}
	if to == "" {
		to = from
	}
	for _, v := range []string{from, to} {
		if _, err := time.Parse(dayLayout, v); err != nil {
			return r, false, "", errBadRange(fmt.Sprintf("bad date %q: want YYYY-MM-DD", v))
		}
	}
	if from > to {
		from, to = to, from
	}
	if to > today {
		to = today
	}
	if from > to {
		from = to
	}
	r = data.Range{From: from, To: to}
	return r, r != (data.Range{From: today, To: today}), "", nil
}

// activityIntervalOptions are the bucket widths (minutes) offered in the
// Activity view's picker, each a multiple of data.MinBucketSeconds (15).
var activityIntervalOptions = []int{15, 30, 45, 60, 90, 120}

// maxActivitySeries caps how many devices the Activity chart draws as
// their own color; the rest fold into one "Other" bar segment (see
// data.GroupSeries) rather than inventing a 9th hue.
const maxActivitySeries = 8

// parseInterval reads "interval" (minutes) from q: a positive multiple of
// 15 up to a day, default 15.
func (s *Server) parseInterval(q url.Values) (int, error) {
	v := q.Get("interval")
	if v == "" {
		return 15, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 || n%15 != 0 || n > 24*60 {
		return 0, errBadRange(fmt.Sprintf("bad interval %q: want a positive multiple of 15 minutes, up to 1440", v))
	}
	return n, nil
}

// Handler returns the HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.page)
	mux.HandleFunc("GET /pane", s.pane)
	mux.HandleFunc("GET /activity", s.activity)
	mux.HandleFunc("POST /activity/block", s.setBlock)
	mux.HandleFunc("GET /favicon.svg", asset("image/svg+xml", faviconSVG))
	mux.HandleFunc("GET /favicon.ico", asset("image/x-icon", faviconICO))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		snap := s.current()
		if snap.Problem != "" {
			http.Error(w, snap.Problem, http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintf(w, "ok %s\n", snap.Built.Format(time.RFC3339))
	})
	return mux
}

// Quick is a preset range link in the date picker.
type Quick struct {
	Label  string
	Token  string // quickPresets token this button sets, e.g. "7d"
	Active bool
}

// RangeView is what page.html and pane.html need about the selected range.
type RangeView struct {
	IP          string // selected client, kept when the range changes
	Range       data.Range
	Custom      bool   // range is not plain today: links must carry from/to (or Quick)
	Quick       string // active quickPresets token, "" for an explicit/default range -- see parseRange
	Label       string // "today", "yesterday", "on Mon Dec 8", "Dec 5 – Dec 11"
	Today       string // max for the date inputs
	Oldest      string // min for the date inputs
	QuickLinks  []Quick
	RefreshSecs int // 0 when the range ends before today (nothing will change)
}

func (s *Server) viewOf(r data.Range, oldest string, custom bool, quick string, ip string) RangeView {
	t := s.today()
	today := day(t)
	v := RangeView{IP: ip, Range: r, Custom: custom, Quick: quick, Today: today, Oldest: oldest, Label: rangeLabel(r, t)}
	if v.Oldest == "" || v.Oldest > r.From {
		v.Oldest = min(r.From, today)
	}
	for _, p := range quickPresets {
		v.QuickLinks = append(v.QuickLinks, Quick{Label: p.Label, Token: p.Token, Active: quick == p.Token})
	}
	if r.To == today {
		v.RefreshSecs = int(s.RefreshEvery.Seconds())
	}
	return v
}

// rangeLabel describes r relative to today.
func rangeLabel(r data.Range, today time.Time) string {
	from, err1 := time.Parse(dayLayout, r.From)
	to, err2 := time.Parse(dayLayout, r.To)
	if err1 != nil || err2 != nil {
		return r.From + " – " + r.To
	}
	t := day(today)
	y := day(today.AddDate(0, 0, -1))
	short := func(d time.Time) string {
		if d.Year() != today.Year() {
			return d.Format("Jan 2, 2006")
		}
		return d.Format("Jan 2")
	}
	switch {
	case r.From == r.To && r.To == t:
		return "today"
	case r.From == r.To && r.To == y:
		return "yesterday"
	case r.From == r.To:
		return "on " + from.Format("Mon ") + short(from)
	}
	return short(from) + " – " + short(to)
}

type pageData struct {
	Snap   *Snapshot
	Active *Tab
	RangeView
}

func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	rng, custom, quick, err := s.parseRange(r.URL.Query())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	snap, err := s.view(rng)
	if err != nil {
		s.Log.Error("build range", "range", rng, "err", err)
		http.Error(w, "could not read the database", http.StatusInternalServerError)
		return
	}
	var active *Tab
	if ip := r.URL.Query().Get("ip"); ip != "" {
		active = snap.ByIP[ip]
		if active == nil {
			http.Error(w, "no data for that IP in the last 30 days", http.StatusNotFound)
			return
		}
	} else if len(snap.Tabs) > 0 {
		active = snap.Tabs[0]
	}
	if active != nil {
		if err := s.fill(active, snap.Range); err != nil {
			s.Log.Error("render", "ip", active.Client.IP, "range", snap.Range, "err", err)
			http.Error(w, "could not read the database", http.StatusInternalServerError)
			return
		}
	}
	ip := ""
	if active != nil {
		ip = active.Client.IP
	}
	s.exec(w, "page.html", pageData{Snap: snap, Active: active, RangeView: s.viewOf(snap.Range, snap.Oldest, custom, quick, ip)})
}

func (s *Server) pane(w http.ResponseWriter, r *http.Request) {
	rng, custom, quick, err := s.parseRange(r.URL.Query())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	snap, err := s.view(rng)
	if err != nil {
		http.Error(w, "could not read the database", http.StatusInternalServerError)
		return
	}
	tab := snap.ByIP[r.URL.Query().Get("ip")]
	if tab == nil {
		http.NotFound(w, r)
		return
	}
	if err := s.fill(tab, snap.Range); err != nil {
		http.Error(w, "could not read the database", http.StatusInternalServerError)
		return
	}
	tld := r.URL.Query().Get("tld")
	for i := range tab.Panes {
		if tab.Panes[i].TLD == tld {
			s.exec(w, "pane.html", struct {
				Tab  *Tab
				Pane *Pane
				RangeView
			}{tab, &tab.Panes[i], s.viewOf(snap.Range, snap.Oldest, custom, quick, tab.Client.IP)})
			return
		}
	}
	http.NotFound(w, r)
}

func (s *Server) exec(w http.ResponseWriter, name string, v any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, name, v); err != nil {
		s.Log.Error("template", "name", name, "err", err)
	}
}

// LegendEntry is one series in the Activity chart's HTML legend (the page
// draws it, not the SVG -- see render.BarChart). IP is "" for the
// synthetic "Other" entry, which links nowhere.
type LegendEntry struct {
	IP    string
	Label string
	Color string
	Hits  int
}

// activityData is what activity.html needs.
type activityData struct {
	RangeView
	IntervalMinutes int
	IntervalOptions []int
	Devices         []DeviceOption
	Device          string // label of the picked device (see RangeView.IP), "" for all
	Legend          []LegendEntry
	Total           int
	SVG             template.HTML
	Detail          *ActivityDetail
	Blocks          *blocksView
	Problem         string
}

// DeviceOption is one entry in the Activity view's device picker.
type DeviceOption struct {
	IP    string
	Label string
	Hits  int
}

// deviceOptions lists every device in series (busiest first, ungrouped, so
// devices the chart folds into "Other" can be picked too). A picked device
// with no traffic in the range is still listed, so the picker keeps showing
// the selection.
func deviceOptions(series []data.ActivitySeries, picked string) []DeviceOption {
	out := make([]DeviceOption, 0, len(series)+1)
	found := picked == ""
	for _, ser := range series {
		out = append(out, DeviceOption{IP: ser.IP, Label: render.SeriesLabel(ser), Hits: ser.Hits})
		found = found || ser.IP == picked
	}
	if !found {
		out = append(out, DeviceOption{IP: picked, Label: picked})
	}
	return out
}

// onlyDevice narrows Activity's results to one client. Windows it made no
// queries in get nil Hits, as Activity itself reports an empty window.
func onlyDevice(buckets []data.Interval, series []data.ActivitySeries, ip string) ([]data.Interval, []data.ActivitySeries) {
	var one []data.ActivitySeries
	for _, ser := range series {
		if ser.IP == ip {
			one = append(one, ser)
		}
	}
	out := make([]data.Interval, len(buckets))
	for i, b := range buckets {
		out[i].Start = b.Start
		if n := b.Hits[ip]; n > 0 {
			out[i].Hits = map[string]int{ip: n}
		}
	}
	return out, one
}

// trimLeadingEmpty drops buckets before the first one with any traffic, so
// the chart's scrollable timeline starts where data actually begins
// instead of extending back through a stretch of empty bars just because a
// wide range (e.g. Last 30 days) was picked. Trailing empty buckets (up to
// "now") are kept -- that's the live edge, not missing history.
func trimLeadingEmpty(buckets []data.Interval) []data.Interval {
	for i, b := range buckets {
		if len(b.Hits) > 0 {
			return buckets[i:]
		}
	}
	return buckets[len(buckets):]
}

// activity serves the per-device traffic bar chart: how many queries each
// device made in bucketed windows of IntervalMinutes across the selected
// range, for every device or just the one picked with "ip". Unlike the Domains view, this is built fresh per request (the
// underlying query is cheap) rather than cached in a Snapshot.
func (s *Server) activity(w http.ResponseWriter, r *http.Request) {
	rng, custom, quick, err := s.parseRange(r.URL.Query())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	minutes, err := s.parseInterval(r.URL.Query())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	st, err := data.Open(s.DBPath)
	if err != nil {
		s.Log.Error("activity: open", "err", err)
		http.Error(w, "could not read the database", http.StatusInternalServerError)
		return
	}
	defer st.Close()

	oldest, _, err := st.Days()
	if err != nil {
		s.Log.Error("activity: days", "err", err)
		http.Error(w, "could not read the database", http.StatusInternalServerError)
		return
	}
	bucketSecs := int64(minutes) * 60
	buckets, series, err := st.Activity(rng, bucketSecs, s.Location) // series: ungrouped, busiest first
	if err != nil {
		s.Log.Error("activity", "range", rng, "interval", minutes, "err", err)
		http.Error(w, "could not read the database", http.StatusInternalServerError)
		return
	}
	ip := r.URL.Query().Get("ip")
	devices := deviceOptions(series, ip)
	charted := series
	if ip != "" {
		buckets, charted = onlyDevice(buckets, series, ip)
	}
	grouped := data.GroupSeries(charted, maxActivitySeries)

	legend := make([]LegendEntry, len(grouped))
	total := 0
	for i, ser := range grouped {
		legend[i] = LegendEntry{IP: ser.IP, Label: render.SeriesLabel(ser), Color: render.ColorFor(ser, i), Hits: ser.Hits}
		total += ser.Hits
	}

	v := activityData{
		RangeView:       s.viewOf(rng, oldest, custom, quick, ip),
		IntervalMinutes: minutes,
		IntervalOptions: activityIntervalOptions,
		Devices:         devices,
		Legend:          legend,
		Total:           total,
	}
	for _, d := range devices {
		if ip != "" && d.IP == ip {
			v.Device = d.Label
		}
	}
	if total > 0 {
		link := func(start time.Time, segmentIP string) string {
			return activityDetailLink(rng, quick, minutes, ip, start, segmentIP)
		}
		v.SVG = template.HTML(render.BarChart(trimLeadingEmpty(buckets), grouped, link)) //nolint:gosec // generated, all text escaped
	}
	v.Detail = s.activityDetail(st, r.URL.Query(), series, bucketSecs)
	v.Blocks = s.blocksFor(ip, r)
	if v.Detail != nil && v.Blocks != nil && r.URL.Query().Get("detail_ip") == ip {
		v.Detail.Blocks = v.Blocks
	}
	s.exec(w, "activity.html", v)
}

// otherSentinel stands in for the empty IP ("Other", see data.GroupSeries)
// in URLs, where an empty query value is indistinguishable from absent.
const otherSentinel = "other"

// activityDetailLink is the href a bar segment's click opens: the current
// range, interval and picked device ("" for all), plus which bucket and client to list. #detail
// scrolls the list into view without any JS. quick, if non-empty, is the
// active quickPresets token (see parseRange) -- carried through instead of
// rng's literal dates, so a reload after clicking into a detail still
// rolls forward with "now" rather than freezing on today's dates.
func activityDetailLink(rng data.Range, quick string, minutes int, picked string, start time.Time, ip string) string {
	if ip == "" {
		ip = otherSentinel
	}
	v := url.Values{"interval": {strconv.Itoa(minutes)},
		"detail_ts": {strconv.FormatInt(start.Unix(), 10)}, "detail_ip": {ip}}
	if picked != "" {
		v.Set("ip", picked)
	}
	if quick != "" {
		v.Set("quick", quick)
	} else {
		v.Set("from", rng.From)
		v.Set("to", rng.To)
	}
	return "/activity?" + v.Encode() + "#detail"
}

// ActivityDetail is the clicked bar segment's domain list, below the
// chart.
type ActivityDetail struct {
	Label      string // device name/IP, or "Other"
	Start, End time.Time
	Rows       []data.QueryRow
	Blocks     *blocksView // non-nil: rows get a block toggle
}

// activityDetail reads detail_ts/detail_ip from q and, if both are
// present and valid, looks up that bucket's domains for that client (or,
// for otherSentinel, every client GroupSeries folded into "Other"). Any
// problem (missing/malformed params, a query error, or a window where
// query-level detail was never recorded) yields a nil Detail rather than
// failing the page -- the chart itself is unaffected.
func (s *Server) activityDetail(st *data.Store, q url.Values, series []data.ActivitySeries, bucketSecs int64) *ActivityDetail {
	tsStr, ip := q.Get("detail_ts"), q.Get("detail_ip")
	if tsStr == "" || ip == "" {
		return nil
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return nil
	}
	var ips []string
	var label string
	if ip == otherSentinel {
		ips = data.OtherIPs(series, maxActivitySeries)
		label = "Other"
	} else {
		ips = []string{ip}
		label = ip
		for _, ser := range series {
			if ser.IP == ip {
				label = render.SeriesLabel(ser)
				break
			}
		}
	}
	rows, err := st.IntervalQueries(ips, ts, bucketSecs)
	if err != nil {
		s.Log.Error("activity: detail", "ts", ts, "ip", ip, "err", err)
		return nil
	}
	start := time.Unix(ts, 0).In(s.Location)
	return &ActivityDetail{Label: label, Start: start, End: start.Add(time.Duration(bucketSecs) * time.Second), Rows: rows}
}
