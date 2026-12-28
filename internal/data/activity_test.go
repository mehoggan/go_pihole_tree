package data

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// activitySchema mirrors the collector's client_interval_hits/clients
// tables (grafana_pihole_tree internal/store).
const activitySchema = `
CREATE TABLE client_interval_hits (source TEXT, client_ip TEXT, interval_ts INTEGER, hits INTEGER,
  PRIMARY KEY (source, client_ip, interval_ts));
CREATE TABLE client_interval_queries (source TEXT, client_ip TEXT, interval_ts INTEGER, domain TEXT, hits INTEGER, blocked_hits INTEGER,
  PRIMARY KEY (source, client_ip, interval_ts, domain));
CREATE TABLE clients (ip TEXT PRIMARY KEY, name TEXT, last_seen TIMESTAMP);`

func seedActivity(t *testing.T, rows [][4]any, extra ...string) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tree.db")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(activitySchema); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if _, err := db.Exec(`INSERT INTO client_interval_hits (source, client_ip, interval_ts, hits) VALUES (?, ?, ?, ?)`,
			r[0], r[1], r[2], r[3]); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range extra {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// dayOf formats the UTC calendar day containing the Unix second ts, for
// building a Range that's guaranteed to match a seeded timestamp.
func dayOf(ts int64) string { return time.Unix(ts, 0).UTC().Format("2006-01-02") }

func TestActivity_BucketsAcrossTheWholeDay(t *testing.T) {
	const day = 1788566400 // 2026-09-05 00:00 UTC
	s := seedActivity(t, [][4]any{
		{"pi1", "10.0.0.5", day + 900, 3},     // 00:15, in bucket 0 (at 30-min width)
		{"pi1", "10.0.0.5", day + 900 + 10, 1}, // same 15-min row, different poll (shouldn't happen, but sums fine)
		{"pi1", "10.0.0.9", day + 3600, 2},     // 01:00, in bucket 2 (at 30-min width)
	})
	buckets, series, err := s.Activity(Range{From: dayOf(day), To: dayOf(day)}, 30*60, time.UTC)
	if err != nil {
		t.Fatalf("Activity: %v", err)
	}
	if len(buckets) != 48 { // a full day of 30-minute windows
		t.Fatalf("len(buckets) = %d, want 48", len(buckets))
	}
	if got := buckets[0].Hits["10.0.0.5"]; got != 4 {
		t.Errorf("bucket 0 (00:00-00:30) hits for .5 = %d, want 4 (both 00:15 rows)", got)
	}
	if buckets[0].Hits["10.0.0.9"] != 0 {
		t.Errorf("bucket 0 should have no traffic from .9")
	}
	if got := buckets[2].Hits["10.0.0.9"]; got != 2 { // 01:00-01:30 is the 3rd half-hour bucket
		t.Errorf("bucket 2 (01:00-01:30) hits for .9 = %d, want 2", got)
	}
	if len(series) != 2 || series[0].IP != "10.0.0.5" || series[0].Hits != 4 || series[1].IP != "10.0.0.9" || series[1].Hits != 2 {
		t.Errorf("series = %+v, want .5 (4, busiest) then .9 (2)", series)
	}
}

// Windows start at local midnight, which in New York isn't a multiple of
// 45, 90 or 120 minutes since the Unix epoch: every hit must still land in
// a returned bucket.
func TestActivity_BucketsAlignToLocalMidnight(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	for _, day := range []string{"2026-12-26", "2026-07-01"} { // EST, EDT
		midnight, err := time.ParseInLocation("2006-01-02", day, ny)
		if err != nil {
			t.Fatal(err)
		}
		var rows [][4]any
		for i := int64(0); i < 96; i++ {
			rows = append(rows, [4]any{"pi1", "10.0.0.5", midnight.Unix() + i*900, 1})
		}
		s := seedActivity(t, rows)
		for _, minutes := range []int{15, 30, 45, 60, 90, 120} {
			buckets, _, err := s.Activity(Range{From: day, To: day}, int64(minutes)*60, ny)
			if err != nil {
				t.Fatalf("Activity: %v", err)
			}
			for i, b := range buckets {
				if got, want := b.Hits["10.0.0.5"], minutes/15; got != want {
					t.Errorf("%s at %d min: bucket %d (%s) = %d hits, want %d", day, minutes, i, b.Label(), got, want)
					break
				}
			}
		}
	}
}

func TestActivity_EmptyBucketsHaveNilHits(t *testing.T) {
	const day = 1788566400 // 2026-09-05 00:00 UTC
	s := seedActivity(t, [][4]any{{"pi1", "10.0.0.5", day, 1}})
	buckets, _, err := s.Activity(Range{From: dayOf(day), To: dayOf(day)}, 60*60, time.UTC)
	if err != nil {
		t.Fatalf("Activity: %v", err)
	}
	if len(buckets) != 24 {
		t.Fatalf("len(buckets) = %d, want 24", len(buckets))
	}
	if buckets[1].Hits != nil {
		t.Errorf("bucket 1 (01:00-02:00) has no traffic, want nil Hits, got %v", buckets[1].Hits)
	}
}

func TestActivity_RejectsNonMultipleBucket(t *testing.T) {
	s := seedActivity(t, nil)
	if _, _, err := s.Activity(Range{From: "2026-12-11", To: "2026-12-11"}, 20*60, time.UTC); err == nil {
		t.Error("want an error for a bucket width that isn't a multiple of 15 minutes")
	}
}

func TestActivity_NamesClientsFromTheClientsTable(t *testing.T) {
	const day = 1788566400 // 2026-09-05 00:00 UTC
	s := seedActivity(t, [][4]any{{"pi1", "10.0.0.5", day, 1}},
		`INSERT INTO clients (ip, name) VALUES ('10.0.0.5', 'laptop')`)
	_, series, err := s.Activity(Range{From: dayOf(day), To: dayOf(day)}, 60*60, time.UTC)
	if err != nil {
		t.Fatalf("Activity: %v", err)
	}
	if len(series) != 1 || series[0].Name != "laptop" {
		t.Errorf("series = %+v, want name \"laptop\"", series)
	}
}

func TestGroupSeries_FoldsExcessIntoOther(t *testing.T) {
	series := []ActivitySeries{{IP: "a", Hits: 5}, {IP: "b", Hits: 3}, {IP: "c", Hits: 2}, {IP: "d", Hits: 1}}
	got := GroupSeries(series, 3)
	want := []ActivitySeries{{IP: "a", Hits: 5}, {IP: "b", Hits: 3}, {IP: "", Name: "Other", Hits: 3}}
	if len(got) != len(want) {
		t.Fatalf("GroupSeries = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestGroupSeries_NoOpUnderTheCap(t *testing.T) {
	series := []ActivitySeries{{IP: "a", Hits: 5}}
	got := GroupSeries(series, 8)
	if len(got) != 1 || got[0] != series[0] {
		t.Errorf("GroupSeries under the cap should be unchanged, got %+v", got)
	}
}

func TestInterval_SlotHits(t *testing.T) {
	b := Interval{Hits: map[string]int{"a": 5, "b": 3, "c": 2}}
	series := GroupSeries([]ActivitySeries{{IP: "a", Hits: 5}, {IP: "b", Hits: 3}, {IP: "c", Hits: 2}}, 2)
	got := b.SlotHits(series)
	if len(got) != 2 || got[0] != 5 || got[1] != 5 { // b (3) + c (2) folded into Other
		t.Errorf("SlotHits = %v, want [5 5]", got)
	}
}

func TestInterval_SlotHitsUnknownClientWithoutOtherIsDropped(t *testing.T) {
	b := Interval{Hits: map[string]int{"a": 5, "stranger": 9}}
	series := []ActivitySeries{{IP: "a", Hits: 5}}
	got := b.SlotHits(series)
	if len(got) != 1 || got[0] != 5 {
		t.Errorf("SlotHits = %v, want [5] (no Other slot to catch \"stranger\")", got)
	}
}

func TestOtherIPs(t *testing.T) {
	series := []ActivitySeries{{IP: "a"}, {IP: "b"}, {IP: "c"}, {IP: "d"}}
	if got := OtherIPs(series, 3); len(got) != 2 || got[0] != "c" || got[1] != "d" {
		t.Errorf("OtherIPs(series, 3) = %v, want [c d]", got)
	}
	if got := OtherIPs(series, 4); got != nil {
		t.Errorf("OtherIPs under the cap = %v, want nil", got)
	}
}

// queryRow is one client_interval_queries row to seed via seedActivity's
// extra SQL statements.
func queryRow(source, clientIP string, ts int64, domain string, hits, blocked int) string {
	return fmt.Sprintf(`INSERT INTO client_interval_queries (source, client_ip, interval_ts, domain, hits, blocked_hits) VALUES ('%s','%s',%d,'%s',%d,%d)`,
		source, clientIP, ts, domain, hits, blocked)
}

func TestIntervalQueries_SumsAcrossRequestedClientsWithinTheWindow(t *testing.T) {
	const ts = 1788566400 // some 15-minute boundary
	s := seedActivity(t, nil,
		queryRow("pi1", "10.0.0.5", ts, "example.com", 3, 0),
		queryRow("pi1", "10.0.0.9", ts, "example.com", 2, 0),      // another client, same window+domain: sums
		queryRow("pi1", "10.0.0.5", ts, "ads.example.com", 1, 1),  // blocked
		queryRow("pi1", "10.0.0.5", ts+900, "later.com", 9, 0),    // next window: excluded
		queryRow("pi1", "10.0.0.1", ts, "nobody-asked.com", 5, 0), // client not requested: excluded
	)

	got, err := s.IntervalQueries([]string{"10.0.0.5", "10.0.0.9"}, ts, 900)
	if err != nil {
		t.Fatalf("IntervalQueries: %v", err)
	}
	want := []QueryRow{{Domain: "example.com", Hits: 5}, {Domain: "ads.example.com", Hits: 1, Blocked: 1}}
	if len(got) != len(want) {
		t.Fatalf("IntervalQueries = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestIntervalQueries_EmptyIPsSkipsTheQuery(t *testing.T) {
	s := seedActivity(t, nil)
	got, err := s.IntervalQueries(nil, 0, 900)
	if err != nil || got != nil {
		t.Errorf("IntervalQueries(nil, ...) = %v, %v; want nil, nil", got, err)
	}
}
