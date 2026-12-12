// Package radial lays out a rooted tree as concentric rings around its root
// so that the drawing is planar: no edge crosses another edge, and no edge
// passes through a node it doesn't connect to.
//
// How planarity is guaranteed:
//
//   - Every leaf gets its own equal angular slot, in DFS order, so every
//     subtree owns a contiguous wedge of the circle and sibling wedges never
//     overlap. A node sits at the middle of its wedge.
//   - A node at depth d sits on ring R[d]. Rings are spaced so neighbouring
//     nodes on any ring are at least 2*NodeRadius+NodeGap apart, and each
//     band is wide enough for its internal nodes' labels (see LabelText) to
//     fit in its inner half.
//   - The root's edges are straight spokes (distinct angles never cross).
//   - A deeper parent P is joined to its children by a "comb" confined to
//     P's own wedge and to the band between R[d] and R[d+1]: a radial stem
//     from P out to the band's middle radius M, an arc along M spanning the
//     children's angles, and a radial drop from M to each child. Combs of
//     different parents live in disjoint wedges, and the band's inner half
//     holds only stems while its outer half holds only drops, so nothing
//     can cross.
//
// Verify checks all of this geometrically and is exercised by the tests.
package radial

import (
	"math"

	"github.com/mehoggan/go_pihole_tree/internal/data"
)

// Options controls spacing, in SVG user units.
type Options struct {
	NodeRadius float64 // radius of every node circle
	NodeGap    float64 // minimum clear space between neighbouring circles
	RingGap    float64 // minimum distance between consecutive rings
	LabelRoom  float64 // minimum margin outside the last ring for leaf labels
}

// DefaultOptions suits counts up to 5 characters inside a node.
func DefaultOptions() Options {
	return Options{NodeRadius: 17, NodeGap: 8, RingGap: 170, LabelRoom: 190}
}

// Placed is one node's position.
type Placed struct {
	Node   *data.Node
	X, Y   float64
	Angle  float64 // radians, 0 = +X axis, increasing clockwise on screen
	Radius float64 // distance from the root
	Depth  int     // ring index, 0 = root
	Parent int     // index into Layout.Nodes, -1 for the root
}

// Comb is the connector from one parent to all of its children.
type Comb struct {
	Parent   int
	Children []int
	// Spoke is true for the root's comb: straight lines from the centre.
	Spoke bool
	// Mid is the radius of the connecting arc (unused for spokes).
	Mid float64
	// ArcFrom/ArcTo are the arc's angular extent, ArcFrom <= ArcTo.
	ArcFrom, ArcTo float64
}

// Layout is a computed drawing.
type Layout struct {
	Opts   Options
	Nodes  []Placed
	Combs  []Comb
	Rings  []float64 // Rings[d] is the radius of depth d (Rings[0] = 0)
	Extent float64   // half-width of the square that contains everything
}

// Compute lays out the tree rooted at root.
func Compute(root *data.Node, o Options) *Layout {
	l := &Layout{Opts: o}

	leaves, maxDepth := 0, 0
	var scan func(n *data.Node, d int)
	scan = func(n *data.Node, d int) {
		if d > maxDepth {
			maxDepth = d
		}
		if n.Leaf() {
			leaves++
		}
		for _, c := range n.Children {
			scan(c, d+1)
		}
	}
	scan(root, 0)

	slot := 2 * math.Pi / float64(leaves)
	// Two nodes on the same ring are at least one slot apart. Make that
	// chord at least 2r+gap on the innermost ring (outer rings are larger).
	// For tiny trees the slot can exceed pi; clamp so the chord formula
	// stays meaningful.
	sep := 2*o.NodeRadius + o.NodeGap
	minR := sep / (2 * math.Sin(math.Min(slot, math.Pi)/2))
	r1 := math.Max(o.RingGap, minR)

	// Band d (between rings d and d+1, d >= 1) holds the stems of depth-d
	// internal nodes in its inner half, with their labels alongside. Widen
	// the band until the longest such label ends before the band's middle.
	inner := make([]float64, maxDepth+1)
	var widest func(n *data.Node, d int)
	widest = func(n *data.Node, d int) {
		if d > 0 && !n.Leaf() {
			inner[d] = math.Max(inner[d], LabelWidth(LabelText(n)))
		}
		for _, c := range n.Children {
			widest(c, d+1)
		}
	}
	widest(root, 0)
	l.Rings = make([]float64, maxDepth+1)
	for d := 1; d <= maxDepth; d++ {
		if d == 1 {
			l.Rings[d] = r1
			continue
		}
		gap := math.Max(o.RingGap, 2*(o.NodeRadius+InnerLabelGap+inner[d-1]+InnerLabelEnd))
		l.Rings[d] = l.Rings[d-1] + gap
	}

	next := 0 // next free leaf slot
	var place func(n *data.Node, d, parent int) (int, float64, float64)
	// place returns the node's index and its wedge's first/last leaf angle.
	place = func(n *data.Node, d, parent int) (int, float64, float64) {
		idx := len(l.Nodes)
		l.Nodes = append(l.Nodes, Placed{Node: n, Parent: parent, Radius: l.Rings[d], Depth: d})
		var lo, hi float64
		var kids []int
		if n.Leaf() {
			lo = (float64(next) + 0.5) * slot
			hi = lo
			next++
		} else {
			first := true
			for _, c := range n.Children {
				ci, clo, chi := place(c, d+1, idx)
				kids = append(kids, ci)
				if first {
					lo = clo
					first = false
				}
				hi = chi
			}
		}
		a := (lo + hi) / 2
		if d == 0 {
			a = 0
		}
		p := &l.Nodes[idx]
		p.Angle = a
		p.X = p.Radius * math.Cos(a)
		p.Y = p.Radius * math.Sin(a)
		if len(kids) > 0 {
			c := Comb{Parent: idx, Children: kids, Spoke: d == 0}
			if !c.Spoke {
				c.Mid = l.Mid(d)
				c.ArcFrom, c.ArcTo = a, a
				for _, k := range kids {
					c.ArcFrom = math.Min(c.ArcFrom, l.Nodes[k].Angle)
					c.ArcTo = math.Max(c.ArcTo, l.Nodes[k].Angle)
				}
			}
			l.Combs = append(l.Combs, c)
		}
		return idx, lo, hi
	}
	place(root, 0, -1)

	// Leaves' labels run outward along their own ray; make room for the
	// longest one to end inside the drawing.
	l.Extent = l.Rings[maxDepth] + o.NodeRadius + o.LabelRoom
	for _, p := range l.Nodes[1:] {
		if p.Node.Leaf() {
			end := p.Radius + o.NodeRadius + LeafLabelGap + LabelWidth(LabelText(p.Node)) + 4
			l.Extent = math.Max(l.Extent, end)
		}
	}
	return l
}

// Gaps between a node's circle and its label, and between an internal
// node's label and the comb's arc, in user units.
const (
	LeafLabelGap  = 4.0
	InnerLabelGap = 2.0
	InnerLabelEnd = 6.0
)

// Mid returns the radius of the arc joining the depth-d ring to the next,
// or 0 if d is the outermost ring.
func (l *Layout) Mid(d int) float64 {
	if d <= 0 || d+1 >= len(l.Rings) {
		return 0
	}
	return (l.Rings[d] + l.Rings[d+1]) / 2
}

// Pt is a point.
type Pt struct{ X, Y float64 }

func polar(r, a float64) Pt { return Pt{r * math.Cos(a), r * math.Sin(a)} }

// arcChord is the length, in user units, of the straight pieces arcs are
// sampled into for verification. At ring radii of a few hundred units the
// gap between chord and true arc is well under 0.01 units.
const arcChord = 4.0

// Polylines returns the comb's geometry as polylines (arcs sampled), each
// starting or ending on a node centre.
func (l *Layout) Polylines(c Comb) [][]Pt {
	p := l.Nodes[c.Parent]
	if c.Spoke {
		var out [][]Pt
		for _, k := range c.Children {
			ch := l.Nodes[k]
			out = append(out, []Pt{{p.X, p.Y}, {ch.X, ch.Y}})
		}
		return out
	}
	out := [][]Pt{{{p.X, p.Y}, polar(c.Mid, p.Angle)}}
	var arc []Pt
	step := arcChord / c.Mid
	for a := c.ArcFrom; a < c.ArcTo; a += step {
		arc = append(arc, polar(c.Mid, a))
	}
	arc = append(arc, polar(c.Mid, c.ArcTo))
	if len(arc) > 1 {
		out = append(out, arc)
	}
	for _, k := range c.Children {
		ch := l.Nodes[k]
		out = append(out, []Pt{polar(c.Mid, ch.Angle), {ch.X, ch.Y}})
	}
	return out
}
