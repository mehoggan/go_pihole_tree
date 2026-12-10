package radial

import (
	"fmt"
	"math"
)

// Verify checks that the layout is planar and uncluttered:
//
//  1. no two node circles overlap or come closer than NodeGap;
//  2. no comb passes through a node it doesn't connect;
//  3. no two combs touch, except where a node's incoming drop meets its own
//     outgoing comb at that node.
//
// It returns the first violation found, or nil.
func (l *Layout) Verify() error {
	r, gap := l.Opts.NodeRadius, l.Opts.NodeGap
	const eps = 1e-6

	for i := range l.Nodes {
		for j := i + 1; j < len(l.Nodes); j++ {
			a, b := l.Nodes[i], l.Nodes[j]
			if d := math.Hypot(a.X-b.X, a.Y-b.Y); d < 2*r+gap-eps {
				return fmt.Errorf("nodes %q and %q are %.1f apart (< %.1f)", a.Node.Path, b.Node.Path, d, 2*r+gap)
			}
		}
	}

	// Clip each comb's polylines to outside every node circle, remembering
	// which nodes the comb is incident to.
	type seg struct{ a, b Pt }
	combSegs := make([][]seg, len(l.Combs))
	incident := make([]map[int]bool, len(l.Combs))
	for ci, c := range l.Combs {
		incident[ci] = map[int]bool{c.Parent: true}
		for _, k := range c.Children {
			incident[ci][k] = true
		}
		for _, pl := range l.Polylines(c) {
			for i := 0; i+1 < len(pl); i++ {
				a, b, ok := clipOutsideCircles(pl[i], pl[i+1], l, incident[ci], r)
				if ok {
					combSegs[ci] = append(combSegs[ci], seg{a, b})
				}
			}
		}
	}

	// 2. Combs vs non-incident nodes (and incident nodes' interiors, which
	// clipping already excluded).
	for ci, segs := range combSegs {
		for ni, n := range l.Nodes {
			if incident[ci][ni] {
				continue
			}
			for _, s := range segs {
				if d := pointSegDist(Pt{n.X, n.Y}, s.a, s.b); d < r+eps {
					return fmt.Errorf("comb from %q passes through node %q (distance %.2f)", l.Nodes[l.Combs[ci].Parent].Node.Path, n.Node.Path, d)
				}
			}
		}
	}

	// 3. Combs vs combs, skipping pairs whose bounding boxes can't touch.
	boxes := make([][4]float64, len(combSegs))
	for i, segs := range combSegs {
		bx := [4]float64{math.Inf(1), math.Inf(1), math.Inf(-1), math.Inf(-1)}
		for _, s := range segs {
			for _, p := range []Pt{s.a, s.b} {
				bx[0], bx[1] = math.Min(bx[0], p.X), math.Min(bx[1], p.Y)
				bx[2], bx[3] = math.Max(bx[2], p.X), math.Max(bx[3], p.Y)
			}
		}
		boxes[i] = bx
	}
	for i := range combSegs {
		for j := i + 1; j < len(combSegs); j++ {
			if a, b := boxes[i], boxes[j]; a[2] < b[0]-eps || b[2] < a[0]-eps || a[3] < b[1]-eps || b[3] < a[1]-eps {
				continue
			}
			for _, s := range combSegs[i] {
				for _, t := range combSegs[j] {
					if segsIntersect(s.a, s.b, t.a, t.b) {
						return fmt.Errorf("comb from %q crosses comb from %q", l.Nodes[l.Combs[i].Parent].Node.Path, l.Nodes[l.Combs[j].Parent].Node.Path)
					}
				}
			}
		}
	}
	return nil
}

// clipOutsideCircles trims segment ab where it starts or ends inside an
// incident node's circle (edges are drawn from the circle's rim, not its
// centre). It reports false if nothing is left.
func clipOutsideCircles(a, b Pt, l *Layout, incident map[int]bool, r float64) (Pt, Pt, bool) {
	for ni := range incident {
		c := Pt{l.Nodes[ni].X, l.Nodes[ni].Y}
		if dist(a, c) < r {
			a = exitPoint(c, r, a, b)
		}
		if dist(b, c) < r {
			b = exitPoint(c, r, b, a)
		}
	}
	return a, b, dist(a, b) > 1e-6
}

// exitPoint returns where the segment from p (inside the circle) towards q
// leaves the circle, or q if q is inside too.
func exitPoint(c Pt, r float64, p, q Pt) Pt {
	dx, dy := q.X-p.X, q.Y-p.Y
	fx, fy := p.X-c.X, p.Y-c.Y
	A := dx*dx + dy*dy
	B := 2 * (fx*dx + fy*dy)
	C := fx*fx + fy*fy - r*r
	disc := B*B - 4*A*C
	if A == 0 || disc < 0 {
		return q
	}
	t := (-B + math.Sqrt(disc)) / (2 * A)
	if t > 1 {
		return q
	}
	// Step a hair past the rim so the clipped end isn't counted as touching.
	t = math.Min(1, t+1e-9)
	return Pt{p.X + t*dx, p.Y + t*dy}
}

func dist(a, b Pt) float64 { return math.Hypot(a.X-b.X, a.Y-b.Y) }

func pointSegDist(p, a, b Pt) float64 {
	dx, dy := b.X-a.X, b.Y-a.Y
	l2 := dx*dx + dy*dy
	if l2 == 0 {
		return dist(p, a)
	}
	t := math.Max(0, math.Min(1, ((p.X-a.X)*dx+(p.Y-a.Y)*dy)/l2))
	return dist(p, Pt{a.X + t*dx, a.Y + t*dy})
}

func cross(o, a, b Pt) float64 { return (a.X-o.X)*(b.Y-o.Y) - (a.Y-o.Y)*(b.X-o.X) }

// side returns p's signed distance from the line through a and b, snapped to
// 0 within tol. Using a distance (not the raw cross product) keeps the
// tolerance meaningful at any scale; without it, collinear segments such as
// a spoke and the stem continuing it produce noise-signed cross products
// that look like a proper crossing.
func side(a, b, p Pt, tol float64) float64 {
	l := dist(a, b)
	if l == 0 {
		return dist(a, p)
	}
	d := cross(a, b, p) / l
	if math.Abs(d) < tol {
		return 0
	}
	return d
}

// segsIntersect reports whether closed segments ab and cd share a point
// (within a small tolerance).
func segsIntersect(a, b, c, d Pt) bool {
	const tol = 1e-6
	d1, d2 := side(c, d, a, tol), side(c, d, b, tol)
	d3, d4 := side(a, b, c, tol), side(a, b, d, tol)
	if d1*d2 < 0 && d3*d4 < 0 {
		return true
	}
	// Touching or collinear: an endpoint lying on the other segment.
	return (d1 == 0 && pointSegDist(a, c, d) < tol) || (d2 == 0 && pointSegDist(b, c, d) < tol) ||
		(d3 == 0 && pointSegDist(c, a, b) < tol) || (d4 == 0 && pointSegDist(d, a, b) < tol)
}
