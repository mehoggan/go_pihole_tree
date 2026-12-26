package render

import (
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/mehoggan/go_pihole_tree/internal/data"
)

// seriesColors is the fixed, never-cycled categorical order a chart with
// up to 8 series draws from (a 9th series folds into "Other" instead --
// see data.GroupSeries). Picking a color by a series' position in this
// slice, not by hashing its IP, is what keeps adjacent bars distinguishable
// for color-blind readers.
var seriesColors = []string{
	"#2a78d6", // blue
	"#eb6834", // orange
	"#1baf7a", // aqua
	"#eda100", // yellow
	"#e87ba4", // magenta
	"#008300", // green
	"#4a3aa7", // violet
	"#e34948", // red
}

// colOther is "Other" (see data.GroupSeries): the muted ink already used
// elsewhere on the page for de-emphasised text, not a 9th hue.
const colOther = "#64748b"

const (
	barMaxWidth  = 20.0 // mark spec: bars capped well under their slot, never filling it
	barGap       = 2.0  // surface gap between stacked segments and between adjacent bars
	barCornerR   = 4.0  // rounds only the outer top of a stack -- see roundedTopRect
	chartHeight  = 220.0
	marginTop    = 10.0
	marginBottom = 34.0
	marginLeft   = 40.0
	marginRight  = 10.0
	// tickPx is the target pixel gap between x-axis ticks. The chart lives
	// in a horizontally scrollable container narrower than the full SVG
	// for any range longer than a day or so (see .barchart's overflow-x),
	// so spacing ticks by a fixed total count (e.g. "~10 across the whole
	// chart") can leave long stretches -- the entire visible viewport,
	// potentially -- with no date/time label at all. A fixed pixel gap
	// instead guarantees any viewport at least this wide always shows one.
	tickPx = 160.0
)

// ColorFor returns series[i]'s bar color: its fixed palette slot, or the
// muted "Other" color for the synthetic entry data.GroupSeries appends.
// Exported so a caller-built legend (see the web package) uses the exact
// colors BarChart drew.
func ColorFor(s data.ActivitySeries, i int) string {
	if s.IP == "" {
		return colOther
	}
	return seriesColors[i%len(seriesColors)]
}

// niceCeil rounds x up to a "nice" axis maximum: 1/2/5 times a power of 10.
func niceCeil(x float64) float64 {
	if x <= 0 {
		return 1
	}
	mag := 1.0
	for mag*10 <= x {
		mag *= 10
	}
	for _, step := range []float64{1, 2, 5, 10} {
		if v := step * mag; v >= x {
			return v
		}
	}
	return 10 * mag
}

// LinkFor builds the href for one bar segment -- its bucket's start time
// and that series' client IP ("" for the synthetic "Other" entry) -- so a
// click can open a detail list elsewhere on the page. A nil LinkFor (see
// BarChart) draws plain, unlinked segments.
type LinkFor func(start time.Time, ip string) string

// BarChart renders buckets as a stacked bar chart, one bar per bucket and
// one stacked segment per entry of series (same order and color slot for
// every bucket, so a series' color never shifts). series should already
// be capped with data.GroupSeries. A caller-provided legend (the page's
// existing .legend/.dot markup) names the colors; this draws no legend of
// its own. If link is non-nil, every segment becomes a clickable <a> built
// from it; pass nil for a static chart.
func BarChart(buckets []data.Interval, series []data.ActivitySeries, link LinkFor) string {
	plotW := marginLeft + marginRight + float64(len(buckets))*(barMaxWidth+barGap)
	if plotW < 280 {
		plotW = 280
	}
	plotH := marginTop + chartHeight + marginBottom
	innerW, innerH := plotW-marginLeft-marginRight, chartHeight

	max := 1.0
	for _, b := range buckets {
		total := 0
		for _, n := range b.SlotHits(series) {
			total += n
		}
		if f := float64(total); f > max {
			max = f
		}
	}
	// Pick a clean step (1/2/5 x 10^n) for the gridlines rather than just
	// quartering a clean top value, so 0/step/2step/3step/4step are all
	// round numbers, not just the top one.
	step := niceCeil(max / 4)
	axisMax := step * 4

	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" class="graph" width="%.0f" height="%.0f" viewBox="0 0 %.0f %.0f" font-family="ui-monospace,Menlo,Consolas,monospace" font-size="11">`,
		plotW, plotH, plotW, plotH)

	// Gridlines + y-axis ticks, rounded to clean numbers, recessive.
	fmt.Fprintf(&b, `<g stroke="#e2e8f0" stroke-width="1" fill="none">`)
	for i := 0; i <= 4; i++ {
		y := marginTop + innerH*(1-float64(i)/4)
		fmt.Fprintf(&b, `<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f"/>`, marginLeft, y, marginLeft+innerW, y)
	}
	b.WriteString(`</g>`)
	for i := 0; i <= 4; i++ {
		y := marginTop + innerH*(1-float64(i)/4)
		v := step * float64(i)
		fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" text-anchor="end" dominant-baseline="middle" fill="#898781">%s</text>`,
			marginLeft-6, y, short(int(v+0.5)))
	}

	// Bars: one stack per bucket, baseline at the bottom of the plot area.
	slotW := barMaxWidth + barGap
	every := int(tickPx/slotW + 0.5)
	if every < 1 {
		every = 1
	}
	// A range spanning more than one calendar day needs the date on every
	// tick -- "3:00 PM" repeats once per day and can't tell them apart.
	tickFormat := "3:04 PM"
	if len(buckets) > 0 && buckets[0].Start.Format("2006-01-02") != buckets[len(buckets)-1].Start.Format("2006-01-02") {
		tickFormat = "Jan 2 3:04 PM"
	}
	for i, bucket := range buckets {
		x := marginLeft + float64(i)*slotW + barGap/2
		hits := bucket.SlotHits(series)
		y := marginTop + innerH // running top of the stack, grows upward from the baseline
		top := true
		for si, n := range hits {
			if n == 0 {
				continue
			}
			h := innerH * float64(n) / axisMax
			if h < 1 {
				h = 1
			}
			y -= h
			segTop := y
			if !top {
				segTop += barGap / 2 // a sliver of surface color between segments
				h -= barGap / 2
			}
			info := fmt.Sprintf("%s: %d queries at %s", SeriesLabel(series[si]), n, bucket.Label())
			tag := "g"
			var href string
			if link != nil {
				tag, href = "a", link(bucket.Start, series[si].IP)
			}
			fmt.Fprintf(&b, `<%s`, tag)
			if href != "" {
				fmt.Fprintf(&b, ` href="%s"`, html.EscapeString(href))
			}
			fmt.Fprintf(&b, `><title>%s</title>`, html.EscapeString(info))
			if top {
				b.WriteString(roundedTopRect(x, segTop, barMaxWidth, h, barCornerR, ColorFor(series[si], si)))
			} else {
				fmt.Fprintf(&b, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="%s"/>`, x, segTop, barMaxWidth, h, ColorFor(series[si], si))
			}
			fmt.Fprintf(&b, `</%s>`, tag)
			top = false
		}
		if i%every == 0 {
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" text-anchor="middle" fill="#898781">%s</text>`,
				x+barMaxWidth/2, marginTop+innerH+16, html.EscapeString(bucket.Start.Format(tickFormat)))
		}
	}

	// Baseline, drawn last so it sits crisp over any bar touching it.
	fmt.Fprintf(&b, `<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#c3c2b7" stroke-width="1"/>`,
		marginLeft, marginTop+innerH, marginLeft+innerW, marginTop+innerH)

	b.WriteString(`</svg>`)
	return b.String()
}

// SeriesLabel is a series' display name: its client name if known, else
// its IP, else "Other".
func SeriesLabel(s data.ActivitySeries) string {
	switch {
	case s.IP == "":
		return "Other"
	case s.Name != "":
		return s.Name + " (" + s.IP + ")"
	default:
		return s.IP
	}
}

// roundedTopRect is a bar segment with its outer top corners rounded by r
// and a square bottom -- the mark spec's "rounded data-end, square at the
// baseline" applied to a stack, where only the outermost top is a true
// data-end; every internal stack boundary stays square.
func roundedTopRect(x, y, w, h, r float64, fill string) string {
	if r*2 > h {
		r = h / 2
	}
	if r*2 > w {
		r = w / 2
	}
	d := fmt.Sprintf("M%.1f %.1f L%.1f %.1f Q%.1f %.1f %.1f %.1f L%.1f %.1f Q%.1f %.1f %.1f %.1f L%.1f %.1f Z",
		x, y+h, // bottom-left, start
		x, y+r, // up the left edge
		x, y, x+r, y, // round the top-left corner (control point, end point)
		x+w-r, y, // across the top
		x+w, y, x+w, y+r, // round the top-right corner
		x+w, y+h, // down the right edge
	)
	return fmt.Sprintf(`<path d="%s" fill="%s"/>`, d, fill)
}
