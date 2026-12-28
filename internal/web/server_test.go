package web

import (
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"github.com/mehoggan/go_pihole_tree/internal/data"
)

// testServer seeds a database with today's and yesterday's counts for
// 10.0.0.5, and one client (10.0.0.8) seen only three days ago.
func testServer(t *testing.T) (*Server, string, string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tree.db")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	today, yday, old := now.Format("2006-01-02"), now.AddDate(0, 0, -1).Format("2006-01-02"), now.AddDate(0, 0, -3).Format("2006-01-02")
	for _, q := range []string{
		`CREATE TABLE domain_segments (day TEXT, source TEXT, client_ip TEXT, full_domain TEXT, segment TEXT, depth INTEGER, parent TEXT, path TEXT, hits INTEGER, blocked_hits INTEGER, risky_hits INTEGER, updated_at TIMESTAMP)`,
		`CREATE TABLE clients (ip TEXT PRIMARY KEY, name TEXT, last_seen TIMESTAMP)`,
		`INSERT INTO domain_segments VALUES ('` + today + `','pi1','10.0.0.5','com','com',0,NULL,'com',4,2,2,0)`,
		`INSERT INTO domain_segments VALUES ('` + today + `','pi1','10.0.0.5','bad.com','bad',1,'com','bad.com',2,2,2,0)`,
		`INSERT INTO domain_segments VALUES ('` + today + `','pi1','10.0.0.5','ok.com','ok',1,'com','ok.com',2,0,0,0)`,
		`INSERT INTO domain_segments VALUES ('` + yday + `','pi1','10.0.0.5','com','com',0,NULL,'com',5,0,0,0)`,
		`INSERT INTO domain_segments VALUES ('` + yday + `','pi1','10.0.0.5','ok.com','ok',1,'com','ok.com',5,0,0,0)`,
		`INSERT INTO domain_segments VALUES ('` + old + `','pi1','10.0.0.8','org','org',0,NULL,'org',7,0,0,0)`,
		`INSERT INTO domain_segments VALUES ('` + old + `','pi1','10.0.0.8','w.org','w',1,'org','w.org',7,0,0,0)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	s := &Server{DBPath: path, MaxNodes: 50, RefreshEvery: 30 * time.Minute, Location: time.UTC,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s.Refresh()
	return s, today, yday, old
}

func get(t *testing.T, s *Server, url string) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", url, nil))
	return rec.Code, rec.Body.String()
}

func TestServer_RendersTabsAndPanes(t *testing.T) {
	s, _, _, _ := testServer(t)
	_, body := get(t, s, "/")
	for _, want := range []string{"10.0.0.5", ".com", "<svg", "#d62728", "Flagged domains", "bad.com", `content="1800"`, `href="/favicon.svg"`,
		"4 queries today", `type="date"`, "Last 30 days"} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing %q", want)
		}
	}
	if code, body := get(t, s, "/pane?ip=10.0.0.5&tld=com"); code != 200 || !strings.Contains(body, "<svg") {
		t.Errorf("pane: %d", code)
	}
	if code, body := get(t, s, "/healthz"); code != 200 {
		t.Errorf("healthz = %d %s", code, body)
	}
}

func TestServer_ListsIdleClients(t *testing.T) {
	s, _, _, old := testServer(t)
	_, body := get(t, s, "/")
	if !strings.Contains(body, `href="/?ip=10.0.0.8" class=" idle"`) {
		t.Errorf("client with no queries today is not listed as idle:\n%s", body)
	}
	code, body := get(t, s, "/?ip=10.0.0.8")
	if code != 200 || !strings.Contains(body, "made no queries today") || !strings.Contains(body, "from="+old+"&amp;to="+old) {
		t.Errorf("idle client page = %d, missing the no-data note or its day link:\n%s", code, body)
	}
	if strings.Contains(body, "<svg") {
		t.Error("idle client page should draw no graph")
	}
	code, body = get(t, s, "/?ip=10.0.0.8&from="+old+"&to="+old)
	if code != 200 || !strings.Contains(body, ".org") || !strings.Contains(body, "<svg") {
		t.Errorf("idle client on its own day = %d, no graph", code)
	}
}

func TestServer_DateRanges(t *testing.T) {
	s, today, yday, _ := testServer(t)

	_, body := get(t, s, "/?ip=10.0.0.5&from="+yday+"&to="+today)
	if !strings.Contains(body, "9 queries") || !strings.Contains(body, "&amp;from="+yday+"&amp;to="+today) {
		t.Errorf("two-day range: want 9 queries and links that keep the range:\n%s", body)
	}
	if !strings.Contains(body, `content="1800"`) {
		t.Error("a range ending today should still auto-refresh")
	}

	_, body = get(t, s, "/?ip=10.0.0.5&from="+yday)
	if !strings.Contains(body, "5 queries yesterday") || strings.Contains(body, "Flagged domains") {
		t.Errorf("yesterday alone: want 5 queries and nothing flagged:\n%s", body)
	}
	if strings.Contains(body, `http-equiv="refresh"`) {
		t.Error("a past range should not auto-refresh")
	}

	// Reversed and future dates are tidied, not rejected.
	future := time.Now().UTC().AddDate(0, 0, 5).Format("2006-01-02")
	_, body = get(t, s, "/?ip=10.0.0.5&from="+future+"&to="+yday)
	if !strings.Contains(body, "9 queries") {
		t.Error("range ending in the future should be capped at today")
	}

	if code, _ := get(t, s, "/?from=12/01/2026"); code != 400 {
		t.Errorf("bad date = %d, want 400", code)
	}
	if code, body := get(t, s, "/pane?ip=10.0.0.5&tld=com&from="+yday+"&to="+yday); code != 200 || !strings.Contains(body, "5 queries yesterday") {
		t.Errorf("pane with range = %d", code)
	}
	if code, _ := get(t, s, "/?ip=10.9.9.9"); code != 404 {
		t.Errorf("unknown IP = %d, want 404", code)
	}
}

// TestParseRange_QuickResolvesFreshEveryCall is the regression test for the
// bug a quick link used to have: Yesterday/Last 7 days/Last 30 days baked
// literal dates into the URL at click-time, so an auto-reloaded (or just
// revisited) page stayed frozen on that original window forever instead of
// rolling forward with "now". A quick token must resolve against the
// server's current clock on every single call.
func TestParseRange_QuickResolvesFreshEveryCall(t *testing.T) {
	s := &Server{Location: time.UTC}
	wantTo := day(s.today())
	wantFrom := day(s.today().AddDate(0, 0, -6))

	r, custom, quick, err := s.parseRange(url.Values{"quick": {"7d"}})
	if err != nil {
		t.Fatalf("parseRange: %v", err)
	}
	if r.From != wantFrom || r.To != wantTo || !custom || quick != "7d" {
		t.Errorf("parseRange(quick=7d) = %+v custom=%v quick=%q, want {%s %s} true \"7d\"", r, custom, quick, wantFrom, wantTo)
	}
}

func TestParseRange_QuickWinsOverStaleFromTo(t *testing.T) {
	// If an old link somehow carries both quick= and leftover from/to (or a
	// caller passes both), the rolling resolution must not be defeated by
	// the literal dates.
	s := &Server{Location: time.UTC}
	want := day(s.today().AddDate(0, 0, -1))
	r, _, _, err := s.parseRange(url.Values{"quick": {"yesterday"}, "from": {"2000-01-01"}, "to": {"2000-01-02"}})
	if err != nil {
		t.Fatalf("parseRange: %v", err)
	}
	if r.From != want || r.To != want {
		t.Errorf("parseRange = %+v, want {%s %s}", r, want, want)
	}
}

func TestParseRange_BadQuickToken(t *testing.T) {
	s := &Server{Location: time.UTC}
	if _, _, _, err := s.parseRange(url.Values{"quick": {"nonsense"}}); err == nil {
		t.Error("want an error for an unknown quick token")
	}
}

func TestServer_QuickRangeRollsForwardAndLinksPreserveIt(t *testing.T) {
	s, today, _, _ := testServer(t)
	week := time.Now().UTC().AddDate(0, 0, -6).Format("2006-01-02")

	code, body := get(t, s, "/?quick=7d")
	if code != 200 {
		t.Fatalf("code = %d", code)
	}
	for _, want := range []string{
		`name="from" value="` + week + `"`,
		`name="to" value="` + today + `"`,
		`quick=7d" class="on"`,
		"&amp;quick=7d",  // tab/pane links must carry the token, not frozen dates
		`content="1800"`, // still auto-refreshes: a rolling range ending today
	} {
		if !strings.Contains(body, want) {
			t.Errorf("quick=7d page missing %q:\n%s", want, body)
		}
	}
}

func TestServer_QuickYesterdayDoesNotAutoRefresh(t *testing.T) {
	s, _, _, _ := testServer(t)
	_, body := get(t, s, "/?quick=yesterday")
	if strings.Contains(body, `http-equiv="refresh"`) {
		t.Error("yesterday is a frozen past day; it should not auto-refresh")
	}
}

func TestServer_ClearLink(t *testing.T) {
	s, _, _, _ := testServer(t)

	// The bare default view has nothing to clear.
	_, body := get(t, s, "/?ip=10.0.0.5")
	if strings.Contains(body, `class="clear"`) {
		t.Errorf("no filter is active; want no Clear link:\n%s", body)
	}

	// A quick preset or an explicit range both show one, pointing back at
	// the bare view (ip kept, no date params at all -- defaults to today).
	for _, url := range []string{"/?ip=10.0.0.5&quick=7d", "/?ip=10.0.0.5&from=2026-01-01&to=2026-01-02"} {
		_, body := get(t, s, url)
		if !strings.Contains(body, `<a class="clear" href="/?ip=10.0.0.5"`) {
			t.Errorf("%s: want a Clear link back to the bare ip-only view:\n%s", url, body)
		}
	}
}

func TestServer_Activity_ClearLinkKeepsIntervalDropsRange(t *testing.T) {
	s, _, _ := activityServer(t)

	_, body := get(t, s, "/activity")
	if strings.Contains(body, `class="clear"`) {
		t.Errorf("no filter is active; want no Clear link:\n%s", body)
	}

	_, body = get(t, s, "/activity?quick=7d&interval=30")
	if !strings.Contains(body, `<a class="clear" href="/activity?interval=30"`) {
		t.Errorf("want a Clear link that keeps interval=30 but drops the date filter:\n%s", body)
	}
}

func TestServer_BadQuickIs400(t *testing.T) {
	s, _, _, _ := testServer(t)
	if code, _ := get(t, s, "/?quick=nonsense"); code != http.StatusBadRequest {
		t.Errorf("bad quick = %d, want 400", code)
	}
}

func TestRangeLabel(t *testing.T) {
	today := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	for r, want := range map[data.Range]string{
		{From: "2026-12-12", To: "2026-12-12"}: "today",
		{From: "2026-12-11", To: "2026-12-11"}: "yesterday",
		{From: "2026-12-08", To: "2026-12-08"}: "on Tue Dec 8",
		{From: "2026-12-06", To: "2026-12-12"}: "Dec 6 – Dec 12",
		{From: "2025-12-30", To: "2026-01-02"}: "Dec 30, 2025 – Jan 2",
	} {
		if got := rangeLabel(r, today); got != want {
			t.Errorf("rangeLabel(%v) = %q, want %q", r, got, want)
		}
	}
}

// activityServer seeds a database with client_interval_hits for today
// (two clients, 15 minutes apart) and one client over maxActivitySeries,
// so both the ordinary chart and the "Other" folding path are exercised.
func activityServer(t *testing.T) (*Server, string, int64) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tree.db")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	today := now.Format("2006-01-02")
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).Unix()
	for _, q := range []string{
		`CREATE TABLE client_interval_hits (source TEXT, client_ip TEXT, interval_ts INTEGER, hits INTEGER, PRIMARY KEY (source, client_ip, interval_ts))`,
		`CREATE TABLE client_interval_queries (source TEXT, client_ip TEXT, interval_ts INTEGER, domain TEXT, hits INTEGER, blocked_hits INTEGER, PRIMARY KEY (source, client_ip, interval_ts, domain))`,
		`CREATE TABLE clients (ip TEXT PRIMARY KEY, name TEXT, last_seen TIMESTAMP)`,
		`CREATE TABLE domain_segments (day TEXT, source TEXT, client_ip TEXT, full_domain TEXT, segment TEXT, depth INTEGER, parent TEXT, path TEXT, hits INTEGER, blocked_hits INTEGER, risky_hits INTEGER, updated_at TIMESTAMP)`,
		fmt.Sprintf(`INSERT INTO client_interval_hits VALUES ('pi1','10.0.0.5',%d,5)`, midnight),
		fmt.Sprintf(`INSERT INTO client_interval_hits VALUES ('pi1','10.0.0.9',%d,2)`, midnight+900),
		`INSERT INTO clients (ip, name) VALUES ('10.0.0.5','laptop')`,
		fmt.Sprintf(`INSERT INTO client_interval_queries VALUES ('pi1','10.0.0.5',%d,'example.com',4,0)`, midnight),
		fmt.Sprintf(`INSERT INTO client_interval_queries VALUES ('pi1','10.0.0.5',%d,'ads.example.com',1,1)`, midnight),
		fmt.Sprintf(`INSERT INTO client_interval_queries VALUES ('pi1','10.0.0.9',%d,'other.com',2,0)`, midnight+900),
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	s := &Server{DBPath: path, MaxNodes: 50, RefreshEvery: 30 * time.Minute, Location: time.UTC,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return s, today, midnight
}

func TestTrimLeadingEmpty(t *testing.T) {
	buckets := []data.Interval{{}, {}, {Hits: map[string]int{"a": 1}}, {}}
	got := trimLeadingEmpty(buckets)
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2 (trimmed before the first non-empty bucket)", len(got))
	}
	if len(got[0].Hits) == 0 {
		t.Error("first remaining bucket should be the one with traffic")
	}
}

func TestTrimLeadingEmpty_AllEmptyReturnsEmpty(t *testing.T) {
	if got := trimLeadingEmpty(make([]data.Interval, 5)); len(got) != 0 {
		t.Errorf("len = %d, want 0", len(got))
	}
}

func TestTrimLeadingEmpty_NoLeadingEmptyIsUnchanged(t *testing.T) {
	buckets := []data.Interval{{Hits: map[string]int{"a": 1}}, {}}
	if got := trimLeadingEmpty(buckets); len(got) != 2 {
		t.Errorf("len = %d, want 2 (nothing to trim)", len(got))
	}
}

func TestServer_Activity_ChartScrollsBackOnlyAsFarAsData(t *testing.T) {
	s, _, _ := activityServer(t)
	// activityServer's only traffic is today. At a 1-day bucket width,
	// "Last 30 days" is 30 buckets but 29 of them (everything before
	// today) are empty -- the rendered chart should be trimmed down to
	// just the 1 bucket with data, not sized for all 30.
	_, body := get(t, s, "/activity?quick=30d&interval=1440")
	if !strings.Contains(body, `width="280"`) {
		t.Errorf("want the chart trimmed to its minimum width (1 real bucket), got:\n%s", body)
	}
}

func TestServer_Activity_RendersBarChartAndLegend(t *testing.T) {
	s, _, _ := activityServer(t)
	code, body := get(t, s, "/activity")
	for _, want := range []string{"<svg", "laptop (10.0.0.5)", "10.0.0.9", "7 queries " + rangeLabelToday(t, s), "every 15 min", `href="/activity" class="active"`, `href="/">Domains`, `<a href="/?ip=10.0.0.5"`,
		`querySelectorAll(".barchart").forEach(function (el) { el.scrollLeft = el.scrollWidth; })`} {
		if !strings.Contains(body, want) {
			t.Errorf("activity page (%d) missing %q:\n%s", code, want, body)
		}
	}
	if code != 200 {
		t.Errorf("code = %d", code)
	}
}

func TestServer_Activity_OtherEntryHasNoLink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tree.db")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	midnight := time.Now().UTC().Truncate(24 * time.Hour).Unix()
	stmts := []string{
		`CREATE TABLE client_interval_hits (source TEXT, client_ip TEXT, interval_ts INTEGER, hits INTEGER, PRIMARY KEY (source, client_ip, interval_ts))`,
		`CREATE TABLE clients (ip TEXT PRIMARY KEY, name TEXT, last_seen TIMESTAMP)`,
		`CREATE TABLE domain_segments (day TEXT, source TEXT, client_ip TEXT, full_domain TEXT, segment TEXT, depth INTEGER, parent TEXT, path TEXT, hits INTEGER, blocked_hits INTEGER, risky_hits INTEGER, updated_at TIMESTAMP)`,
	}
	for i := 0; i < 9; i++ { // one more than maxActivitySeries, so the 9th folds into "Other"
		stmts = append(stmts, fmt.Sprintf(`INSERT INTO client_interval_hits VALUES ('pi1','10.0.0.%d',%d,%d)`, i, midnight, 9-i))
	}
	for _, q := range stmts {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	s := &Server{DBPath: path, Location: time.UTC, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	_, body := get(t, s, "/activity")
	if !strings.Contains(body, `<span class="dot" style="background:#64748b"></span>Other`) {
		t.Errorf("want an un-linked Other entry:\n%s", body)
	}
	if strings.Contains(body, `href="/?ip="`) {
		t.Error("Other must not render a link (its IP is empty)")
	}
}

// rangeLabelToday is "today" for the server's own clock, matching how the
// page phrases the default range.
func rangeLabelToday(t *testing.T, s *Server) string {
	t.Helper()
	return rangeLabel(data.Range{From: day(s.today()), To: day(s.today())}, s.today())
}

func TestServer_Activity_DifferentIntervalWidths(t *testing.T) {
	s, today, _ := activityServer(t)
	// At 30-minute width the two clients' 15-minute-apart hits land in the
	// same bucket; the SVG should draw both as one stack.
	_, body := get(t, s, "/activity?interval=30&from="+today+"&to="+today)
	if !strings.Contains(body, "every 30 min") || !strings.Contains(body, "<svg") {
		t.Errorf("30-minute interval not reflected:\n%s", body)
	}
}

func TestServer_Activity_QuickRangeRollsForward(t *testing.T) {
	s, today, _ := activityServer(t)
	week := time.Now().UTC().AddDate(0, 0, -6).Format("2006-01-02")

	_, body := get(t, s, "/activity?quick=7d&interval=30")
	for _, want := range []string{
		`name="from" value="` + week + `"`,
		`name="to" value="` + today + `"`,
		`quick=7d&amp;interval=30" class="on"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("activity quick=7d missing %q:\n%s", want, body)
		}
	}
}

func TestServer_Activity_DetailLinkCarriesQuickInsteadOfFrozenDates(t *testing.T) {
	s, _, midnight := activityServer(t)
	_, body := get(t, s, "/activity?quick=today")
	if !strings.Contains(body, "quick=today") {
		t.Fatalf("expected a segment link carrying quick=today:\n%s", body)
	}
	if strings.Contains(body, fmt.Sprintf("detail_ts=%d", midnight)) && strings.Contains(body, "&amp;from=") {
		t.Error("a segment link under a quick range should carry quick=, not frozen from/to")
	}
}

func TestServer_Activity_BadInterval(t *testing.T) {
	s, _, _ := activityServer(t)
	if code, _ := get(t, s, "/activity?interval=20"); code != http.StatusBadRequest {
		t.Errorf("interval=20 (not a multiple of 15) code = %d, want 400", code)
	}
}

func TestServer_Activity_NoTraffic(t *testing.T) {
	s, _, _ := activityServer(t)
	_, body := get(t, s, "/activity?from=2020-01-01&to=2020-01-01")
	if !strings.Contains(body, "No traffic in this range") || strings.Contains(body, "<svg") {
		t.Errorf("empty range should show the no-data message and no chart:\n%s", body)
	}
}

func TestServer_Activity_DetailListsDomainsBlockedInRedAndBold(t *testing.T) {
	s, _, midnight := activityServer(t)
	_, body := get(t, s, fmt.Sprintf("/activity?detail_ts=%d&detail_ip=10.0.0.5", midnight))
	for _, want := range []string{
		`id="detail"`, "laptop (10.0.0.5)",
		`<td class="blocked">ads.example.com</td>`, `<td class="num">1</td><td class="num muted">1 blocked</td>`,
		`<td>example.com</td>`, `<td class="num">4</td><td class="num muted"></td>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("detail section missing %q:\n%s", want, body)
		}
	}
	if !strings.Contains(body, `class="detail-list"`) {
		t.Error("detail rows should sit in the scrollable .detail-list container")
	}
}

func TestServer_Activity_DetailOtherUnionsFoldedClients(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tree.db")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	midnight := time.Now().UTC().Truncate(24 * time.Hour).Unix()
	stmts := []string{
		`CREATE TABLE client_interval_hits (source TEXT, client_ip TEXT, interval_ts INTEGER, hits INTEGER, PRIMARY KEY (source, client_ip, interval_ts))`,
		`CREATE TABLE client_interval_queries (source TEXT, client_ip TEXT, interval_ts INTEGER, domain TEXT, hits INTEGER, blocked_hits INTEGER, PRIMARY KEY (source, client_ip, interval_ts, domain))`,
		`CREATE TABLE clients (ip TEXT PRIMARY KEY, name TEXT, last_seen TIMESTAMP)`,
		`CREATE TABLE domain_segments (day TEXT, source TEXT, client_ip TEXT, full_domain TEXT, segment TEXT, depth INTEGER, parent TEXT, path TEXT, hits INTEGER, blocked_hits INTEGER, risky_hits INTEGER, updated_at TIMESTAMP)`,
	}
	for i := 0; i < 9; i++ { // one more than maxActivitySeries: the 9th (least busy) folds into "Other"
		stmts = append(stmts, fmt.Sprintf(`INSERT INTO client_interval_hits VALUES ('pi1','10.0.0.%d',%d,%d)`, i, midnight, 9-i))
	}
	// The two least-busy clients (7 and 8) are the ones GroupSeries folds
	// into "Other" for a field of 9 with maxActivitySeries=8.
	stmts = append(stmts,
		fmt.Sprintf(`INSERT INTO client_interval_queries VALUES ('pi1','10.0.0.7',%d,'shared.com',2,0)`, midnight),
		fmt.Sprintf(`INSERT INTO client_interval_queries VALUES ('pi1','10.0.0.8',%d,'shared.com',3,0)`, midnight),
		fmt.Sprintf(`INSERT INTO client_interval_queries VALUES ('pi1','10.0.0.0',%d,'not-other.com',99,0)`, midnight), // busiest, kept: must not leak in
	)
	for _, q := range stmts {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	s := &Server{DBPath: path, Location: time.UTC, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	_, body := get(t, s, fmt.Sprintf("/activity?detail_ts=%d&detail_ip=other", midnight))
	if !strings.Contains(body, "<h2>Other ") || !strings.Contains(body, "<td>shared.com</td><td class=\"num\">5</td>") {
		t.Errorf("Other detail should union 10.0.0.7 and 10.0.0.8's 2+3 hits on shared.com:\n%s", body)
	}
	if strings.Contains(body, "not-other.com") {
		t.Error("a kept (non-folded) client's domain must not appear in Other's detail")
	}
}

func TestServer_Activity_DevicePicker(t *testing.T) {
	s, _, midnight := activityServer(t)

	_, body := get(t, s, "/activity")
	for _, want := range []string{`<option value="">All devices</option>`,
		`<option value="10.0.0.5">laptop (10.0.0.5) (5)</option>`, `<option value="10.0.0.9">10.0.0.9 (2)</option>`} {
		if !strings.Contains(body, want) {
			t.Errorf("all devices: missing %q", want)
		}
	}
	if strings.Contains(body, "<div class=\"barchart\" data-latest") {
		t.Error("all devices: the chart should open at the live edge")
	}

	_, body = get(t, s, "/activity?ip=10.0.0.9&quick=7d&interval=30")
	for _, want := range []string{
		`<option value="10.0.0.9" selected>`, `<option value="10.0.0.5">`, // others stay pickable
		"2 queries ", "from 10.0.0.9, bucketed", `<div class="barchart" data-latest`,
		`href="/activity?ip=10.0.0.9&amp;interval=30"`,                                     // Clear
		`href="/activity?ip=10.0.0.9&amp;quick=today&amp;interval=30"`,                     // quick links
		fmt.Sprintf("detail_ts=%d&amp;interval=30&amp;ip=10.0.0.9&amp;quick=7d", midnight), // bars
	} {
		if !strings.Contains(body, want) {
			t.Errorf("one device: missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "detail_ip=10.0.0.5") {
		t.Error("one device: another device's bars are drawn")
	}
}

func TestServer_Activity_DevicePickerNoTraffic(t *testing.T) {
	s, _, _ := activityServer(t)
	_, body := get(t, s, "/activity?ip=10.0.0.77")
	if !strings.Contains(body, "No traffic from 10.0.0.77 in this range") || !strings.Contains(body, `<option value="10.0.0.77" selected>`) || strings.Contains(body, "<svg") {
		t.Errorf("want a no-traffic message that keeps the selection:\n%s", body)
	}
	_, body = get(t, s, "/activity?ip="+url.QueryEscape(`"><script>alert(1)</script>`))
	if strings.Contains(body, "<script>alert") {
		t.Error("ip is not escaped")
	}
}

func TestOnlyDevice_TrimsToThatDevicesFirstTraffic(t *testing.T) {
	buckets := []data.Interval{{Hits: map[string]int{"a": 9}}, {Hits: map[string]int{"a": 1, "b": 2}}, {}}
	got, series := onlyDevice(buckets, []data.ActivitySeries{{IP: "a", Hits: 10}, {IP: "b", Hits: 2}}, "b")
	if len(series) != 1 || series[0].IP != "b" {
		t.Errorf("series = %+v, want just b", series)
	}
	if got = trimLeadingEmpty(got); len(got) != 2 || len(got[0].Hits) != 1 || got[0].Hits["b"] != 2 {
		t.Errorf("buckets = %+v, want to start at b's first traffic, without a's hits", got)
	}
}

func TestServer_Activity_DetailMissingParamsShowsNoSection(t *testing.T) {
	s, _, _ := activityServer(t)
	_, body := get(t, s, "/activity")
	if strings.Contains(body, `id="detail"`) {
		t.Error("no detail_ts/detail_ip means no detail section")
	}
}

func TestServer_Activity_DetailWithNoRecordedQueriesSaysSo(t *testing.T) {
	s, _, midnight := activityServer(t)
	// 10.0.0.5 has query detail at midnight, but none at midnight+900 (its
	// only hits are in the first bucket) -- the pre-upgrade-data case,
	// where a hits row exists with no matching query-detail rows.
	_, body := get(t, s, fmt.Sprintf("/activity?detail_ts=%d&detail_ip=10.0.0.5", midnight+900))
	if !strings.Contains(body, "No domain detail recorded for this window") {
		t.Errorf("want the no-detail-recorded message:\n%s", body)
	}
}

func TestFavicon(t *testing.T) {
	s := &Server{}
	for path, ctype := range map[string]string{"/favicon.svg": "image/svg+xml", "/favicon.ico": "image/x-icon"} {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != 200 || rec.Header().Get("Content-Type") != ctype || rec.Body.Len() == 0 {
			t.Errorf("%s: %d %q %d bytes", path, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
		}
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/favicon.svg", nil))
	if b := rec.Body.String(); !strings.Contains(b, "radialGradient") || !strings.HasPrefix(b, "<svg") {
		t.Errorf("favicon.svg is not the web icon: %.80q", b)
	}
}
