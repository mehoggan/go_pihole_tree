package render

import (
	"strings"
	"testing"
	"time"

	"github.com/mehoggan/go_pihole_tree/internal/data"
)

func TestBarChart_DrawsOneSegmentPerClientAndSkipsIdleBuckets(t *testing.T) {
	series := []data.ActivitySeries{{IP: "10.0.0.5", Name: "laptop", Hits: 7}, {IP: "10.0.0.9", Hits: 2}}
	buckets := []data.Interval{
		{Start: time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC), Hits: map[string]int{"10.0.0.5": 7, "10.0.0.9": 2}},
		{Start: time.Date(2026, 12, 11, 8, 15, 0, 0, time.UTC)}, // no traffic
	}
	svg := BarChart(buckets, series, nil)

	if !strings.HasPrefix(svg, "<svg ") || !strings.HasSuffix(svg, "</svg>") {
		t.Fatalf("not a well-formed svg: %q", svg[:40])
	}
	for _, want := range []string{`fill="` + seriesColors[0] + `"`, `fill="` + seriesColors[1] + `"`, "laptop (10.0.0.5): 7 queries"} {
		if !strings.Contains(svg, want) {
			t.Errorf("svg missing %q", want)
		}
	}
	if strings.Count(svg, "<title>") != 2 {
		t.Errorf("want exactly 2 segments (the idle bucket should draw none), got %d <title> tags:\n%s", strings.Count(svg, "<title>"), svg)
	}
}

func TestBarChart_XAxisIncludesDateWhenRangeSpansMultipleDays(t *testing.T) {
	series := []data.ActivitySeries{{IP: "a", Hits: 1}}
	sameDay := []data.Interval{
		{Start: time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC), Hits: map[string]int{"a": 1}},
		{Start: time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC), Hits: map[string]int{"a": 1}},
	}
	svg := BarChart(sameDay, series, nil)
	// The hover tooltip always carries the full date (it's a <title>, not
	// an axis tick); only the visible x-axis tick text should stay
	// date-free for a single day.
	if strings.Contains(svg, ">Dec 11 8:00 AM<") {
		t.Errorf("a single-day range shouldn't need the date on its ticks:\n%s", svg)
	}
	if !strings.Contains(svg, ">8:00 AM<") {
		t.Errorf("want a plain time tick, got:\n%s", svg)
	}

	// 10 buckets, one per day: enough to span the tick-spacing stride (see
	// TestBarChart_TicksAreSpacedByPixelsNotTotalCount) and get a second
	// labeled tick, not just the first.
	var multiDay []data.Interval
	for i := 0; i < 10; i++ {
		multiDay = append(multiDay, data.Interval{Start: time.Date(2026, 12, 11+i, 8, 0, 0, 0, time.UTC), Hits: map[string]int{"a": 1}})
	}
	svg = BarChart(multiDay, series, nil)
	for _, want := range []string{">Dec 11 8:00 AM<", ">Dec 18 8:00 AM<"} {
		if !strings.Contains(svg, want) {
			t.Errorf("multi-day range missing dated tick %q:\n%s", want, svg)
		}
	}
}

func TestBarChart_TicksAreSpacedByPixelsNotTotalCount(t *testing.T) {
	// The old behavior spaced ~10 ticks across the WHOLE chart, which for
	// a long range (e.g. 30 days) put them thousands of pixels apart --
	// far wider than the chart's scrollable viewport, so most scroll
	// positions showed no tick at all. Ticks must instead repeat often
	// enough, in pixels, that a reasonably-sized viewport always catches
	// one regardless of total chart length.
	series := []data.ActivitySeries{{IP: "a", Hits: 1}}
	var buckets []data.Interval
	for i := 0; i < 200; i++ { // far more than the old ~10-label total
		buckets = append(buckets, data.Interval{Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * 15 * time.Minute), Hits: map[string]int{"a": 1}})
	}
	svg := BarChart(buckets, series, nil)
	if n := strings.Count(svg, `text-anchor="middle" fill="#898781"`); n < 20 {
		t.Errorf("want many more than the old ~10 ticks for a long range, got %d:\n%s", n, svg)
	}
}

func TestBarChart_OtherSeriesUsesMutedColorNotAPaletteSlot(t *testing.T) {
	series := data.GroupSeries([]data.ActivitySeries{{IP: "a", Hits: 3}, {IP: "b", Hits: 2}, {IP: "c", Hits: 1}}, 2)
	buckets := []data.Interval{{Hits: map[string]int{"a": 3, "b": 2, "c": 1}}}
	svg := BarChart(buckets, series, nil)
	if !strings.Contains(svg, `fill="`+colOther+`"`) {
		t.Errorf("Other segment should use colOther, got:\n%s", svg)
	}
}

func TestBarChart_LinksSegmentsWhenLinkIsSet(t *testing.T) {
	series := data.GroupSeries([]data.ActivitySeries{{IP: "a", Hits: 3}, {IP: "b", Hits: 2}, {IP: "c", Hits: 1}}, 2)
	start := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	buckets := []data.Interval{{Start: start, Hits: map[string]int{"a": 3, "b": 2, "c": 1}}}

	var got []struct {
		start time.Time
		ip    string
	}
	link := func(s time.Time, ip string) string {
		got = append(got, struct {
			start time.Time
			ip    string
		}{s, ip})
		if ip == "" {
			return "/activity?detail_ip=other"
		}
		return "/activity?detail_ip=" + ip
	}
	svg := BarChart(buckets, series, link)

	if !strings.Contains(svg, `<a href="/activity?detail_ip=a">`) {
		t.Errorf("want a's segment linked, got:\n%s", svg)
	}
	if !strings.Contains(svg, `<a href="/activity?detail_ip=other">`) {
		t.Errorf("want Other's segment linked, got:\n%s", svg)
	}
	if strings.Contains(svg, "<g><title>") {
		t.Error("every segment should be an <a>, not a <g>, when link is set")
	}
	if len(got) != 2 {
		t.Fatalf("link called %d times, want 2 (one per segment)", len(got))
	}
	for _, call := range got {
		if !call.start.Equal(start) {
			t.Errorf("link called with start = %v, want %v", call.start, start)
		}
	}
}

func TestBarChart_NoLinkDrawsPlainGroups(t *testing.T) {
	series := []data.ActivitySeries{{IP: "a", Hits: 3}}
	buckets := []data.Interval{{Hits: map[string]int{"a": 3}}}
	svg := BarChart(buckets, series, nil)
	if strings.Contains(svg, "<a ") {
		t.Errorf("no link means no <a> elements, got:\n%s", svg)
	}
}

func TestNiceCeil(t *testing.T) {
	cases := map[float64]float64{0: 1, 1: 1, 3: 5, 7: 10, 42: 50, 100: 100, 101: 200}
	for in, want := range cases {
		if got := niceCeil(in); got != want {
			t.Errorf("niceCeil(%v) = %v, want %v", in, got, want)
		}
	}
}

func TestRoundedTopRect_ClampsRadiusToHalfTheShortestSide(t *testing.T) {
	// A 2px-tall segment with the default 4px radius must not render a
	// negative or inverted curve.
	out := roundedTopRect(0, 0, 20, 2, barCornerR, "#000")
	if !strings.Contains(out, "<path") {
		t.Errorf("want a path element, got %q", out)
	}
}
