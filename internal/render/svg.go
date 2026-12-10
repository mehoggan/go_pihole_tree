// Package render draws a radial.Layout as an SVG string.
//
// Label placement keeps text off the graph:
//   - Leaf labels run radially outward from the node. A leaf's own slot is
//     empty beyond it, and neighbouring slots are at least one node diameter
//     away, so the text has a clear corridor.
//   - Internal-node labels run alongside the node's outgoing stem, offset
//     sideways, and are truncated to end before the comb's arc. The full
//     domain is always in the node's tooltip.
package render

import (
	"fmt"
	"html"
	"math"
	"strings"

	"github.com/mehoggan/go_pihole_tree/internal/radial"
)

const (
	fontSize  = 11.0
	charWidth = 6.6 // monospace advance at fontSize
)

// Colours.
const (
	colFlagged     = "#d62728" // flagged domain itself
	colFlaggedPath = "#d62728" // outline of ancestors of a flagged domain
	colEdge        = "#9aa4b2"
	colRoot        = "#334155"
	colMore        = "#e2e8f0"
)

// SVG renders l. Node fill darkens with traffic (log scale relative to the
// busiest node below the root); flagged domains are red.
func SVG(l *radial.Layout) string {
	o := l.Opts
	var b strings.Builder
	minX, minY, maxX, maxY := contentBounds(l)
	const pad = 12.0
	w, h := maxX-minX+2*pad, maxY-minY+2*pad
	// width/height give the natural size; the page CSS only ever shrinks it
	// (max-width), so small trees aren't blown up.
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%.0f" height="%.0f" viewBox="%.1f %.1f %.1f %.1f" font-family="ui-monospace,Menlo,Consolas,monospace" font-size="%.0f">`,
		w, h, minX-pad, minY-pad, w, h, fontSize)

	// Edges first so nodes sit on top.
	fmt.Fprintf(&b, `<g fill="none" stroke="%s" stroke-width="1.6">`, colEdge)
	for _, c := range l.Combs {
		p := l.Nodes[c.Parent]
		if c.Spoke {
			for _, k := range c.Children {
				ch := l.Nodes[k]
				a := ch.Angle
				fmt.Fprintf(&b, `<path d="M%s L%s"/>`, pt(o.NodeRadius, a), pt(ch.Radius-o.NodeRadius, a))
			}
			continue
		}
		var d strings.Builder
		fmt.Fprintf(&d, "M%s L%s", pt(p.Radius+o.NodeRadius, p.Angle), pt(c.Mid, p.Angle))
		if c.ArcTo > c.ArcFrom {
			large := 0
			if c.ArcTo-c.ArcFrom > math.Pi {
				large = 1
			}
			fmt.Fprintf(&d, " M%s A%.2f %.2f 0 %d 1 %s", pt(c.Mid, c.ArcFrom), c.Mid, c.Mid, large, pt(c.Mid, c.ArcTo))
		}
		for _, k := range c.Children {
			ch := l.Nodes[k]
			fmt.Fprintf(&d, " M%s L%s", pt(c.Mid, ch.Angle), pt(ch.Radius-o.NodeRadius, ch.Angle))
		}
		fmt.Fprintf(&b, `<path d="%s"/>`, d.String())
	}
	b.WriteString(`</g>`)

	maxHits := 1
	for i, n := range l.Nodes {
		if i > 0 && n.Node.More == 0 && n.Node.Hits > maxHits {
			maxHits = n.Node.Hits
		}
	}

	for i, p := range l.Nodes {
		n := p.Node
		fill, stroke, text, dash := trafficFill(n.Hits, maxHits), "#1e293b", "#0f172a", ""
		switch {
		case i == 0:
			fill, text = colRoot, "#ffffff"
			if n.Flagged > 0 {
				stroke = colFlaggedPath
			}
		case n.More > 0:
			fill, stroke, dash = colMore, "#64748b", ` stroke-dasharray="3 2"`
		case n.FlaggedDirectly():
			fill, stroke, text = colFlagged, "#7f1d1d", "#ffffff"
		case n.Flagged > 0:
			stroke = colFlaggedPath
		}
		if luminance(fill) < 0.45 {
			text = "#ffffff"
		}
		sw := 1.2
		if stroke == colFlaggedPath && !n.FlaggedDirectly() {
			sw = 3
		}
		tip := n.Path
		if n.More > 0 {
			tip = fmt.Sprintf("%d smaller domains under %s", n.More, strings.TrimSuffix(n.Path, "/+more"))
		}
		tip = fmt.Sprintf("%s\n%d queries, %d blocked, %d flagged", tip, n.Hits, n.Blocked, n.Flagged)
		fmt.Fprintf(&b, `<g><title>%s</title><circle cx="%.2f" cy="%.2f" r="%.1f" fill="%s" stroke="%s" stroke-width="%.1f"%s/>`,
			html.EscapeString(tip), p.X, p.Y, o.NodeRadius, fill, stroke, sw, dash)
		fmt.Fprintf(&b, `<text x="%.2f" y="%.2f" text-anchor="middle" dominant-baseline="central" font-size="%.1f" font-weight="600" fill="%s">%s</text>`,
			p.X, p.Y, countFont(n.Hits), text, short(n.Hits))
		if i > 0 {
			writeLabel(&b, l, p)
		}
		b.WriteString(`</g>`)
	}
	b.WriteString(`</svg>`)
	return b.String()
}

// contentBounds returns the box around every node circle and the far end
// of every leaf label, so small trees aren't lost in empty margin.
func contentBounds(l *radial.Layout) (minX, minY, maxX, maxY float64) {
	r := l.Opts.NodeRadius
	minX, minY, maxX, maxY = math.Inf(1), math.Inf(1), math.Inf(-1), math.Inf(-1)
	grow := func(x, y float64) {
		minX, minY = math.Min(minX, x), math.Min(minY, y)
		maxX, maxY = math.Max(maxX, x), math.Max(maxY, y)
	}
	for i, p := range l.Nodes {
		grow(p.X-r, p.Y-r)
		grow(p.X+r, p.Y+r)
		if i == 0 || !p.Node.Leaf() {
			continue
		}
		text, start, _ := labelGeometry(l, p)
		end := start + float64(len([]rune(text)))*charWidth
		c, s := math.Cos(p.Angle), math.Sin(p.Angle)
		for _, side := range []float64{-fontSize, fontSize} {
			grow(end*c-side*s, end*s+side*c)
		}
	}
	return
}

// labelGeometry returns the (possibly truncated) label text, its distance
// from the root along the node's ray, and its sideways offset.
func labelGeometry(l *radial.Layout, p radial.Placed) (string, float64, float64) {
	o := l.Opts
	label := p.Node.Label
	start := p.Radius + o.NodeRadius + 4
	offset := 0.0
	room := l.Extent - start // leaves: outward corridor to the drawing's edge
	if !p.Node.Leaf() {
		// Beside the outgoing stem (shifted sideways by half a line plus a
		// margin), ending before the comb's arc at the band's middle.
		start = p.Radius + o.NodeRadius + 2
		offset = fontSize*0.5 + 3
		room = p.Radius + o.RingGap/2 - start - 6
	}
	maxChars := int(room / charWidth)
	if maxChars < 1 {
		return "", start, offset
	}
	if r := []rune(label); len(r) > maxChars {
		label = string(r[:maxChars-1]) + "…"
	}
	return label, start, offset
}

func writeLabel(b *strings.Builder, l *radial.Layout, p radial.Placed) {
	label, start, offset := labelGeometry(l, p)
	if label == "" {
		return
	}

	deg := p.Angle * 180 / math.Pi
	flip := math.Cos(p.Angle) < 0 // left half: rotate 180 so text reads left-to-right
	// Position along the radial line at `start`, shifted perpendicular by
	// `offset` (clockwise side).
	x := start*math.Cos(p.Angle) - offset*math.Sin(p.Angle)
	y := start*math.Sin(p.Angle) + offset*math.Cos(p.Angle)
	anchor := "start"
	if flip {
		deg += 180
		anchor = "end"
	}
	var weight string
	if p.Node.FlaggedDirectly() {
		weight = ` font-weight="700" fill="` + colFlagged + `"`
	} else {
		weight = ` fill="#334155"`
	}
	fmt.Fprintf(b, `<text x="%.2f" y="%.2f" text-anchor="%s" dominant-baseline="central" transform="rotate(%.2f %.2f %.2f)"%s>%s</text>`,
		x, y, anchor, deg, x, y, weight, html.EscapeString(label))
}

func pt(r, a float64) string { return fmt.Sprintf("%.2f %.2f", r*math.Cos(a), r*math.Sin(a)) }

// short formats a count to fit inside a node: 999, 1.2k, 12k, 1.2M.
func short(n int) string {
	switch {
	case n < 1000:
		return fmt.Sprint(n)
	case n < 10000:
		return fmt.Sprintf("%.1fk", float64(n)/1000)
	case n < 1000000:
		return fmt.Sprintf("%dk", n/1000)
	default:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	}
}

func countFont(n int) float64 {
	if len(short(n)) >= 4 {
		return 9.5
	}
	return 11
}

// trafficFill maps hits to a blue ramp on a log scale.
func trafficFill(hits, max int) string {
	t := 0.0
	if max > 1 && hits > 0 {
		t = math.Log(float64(hits)) / math.Log(float64(max))
	}
	t = math.Max(0, math.Min(1, t))
	// #dbeafe (light) -> #1d4ed8 (dark)
	lerp := func(a, b int) int { return int(math.Round(float64(a) + t*float64(b-a))) }
	return fmt.Sprintf("#%02x%02x%02x", lerp(0xdb, 0x1d), lerp(0xea, 0x4e), lerp(0xfe, 0xd8))
}

func luminance(hex string) float64 {
	var r, g, b int
	if _, err := fmt.Sscanf(hex, "#%02x%02x%02x", &r, &g, &b); err != nil {
		return 1
	}
	return (0.299*float64(r) + 0.587*float64(g) + 0.114*float64(b)) / 255
}
