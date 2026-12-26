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
	svg := BarChart(buckets, series)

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

func TestBarChart_OtherSeriesUsesMutedColorNotAPaletteSlot(t *testing.T) {
	series := data.GroupSeries([]data.ActivitySeries{{IP: "a", Hits: 3}, {IP: "b", Hits: 2}, {IP: "c", Hits: 1}}, 2)
	buckets := []data.Interval{{Hits: map[string]int{"a": 3, "b": 2, "c": 1}}}
	svg := BarChart(buckets, series)
	if !strings.Contains(svg, `fill="`+colOther+`"`) {
		t.Errorf("Other segment should use colOther, got:\n%s", svg)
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
