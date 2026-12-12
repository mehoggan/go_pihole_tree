package radial

import (
	"fmt"
	"math/rand"
	"testing"

	"github.com/mehoggan/go_pihole_tree/internal/data"
)

func node(label string, depth int, kids ...*data.Node) *data.Node {
	n := &data.Node{Label: label, Path: label, Depth: depth, Hits: 1}
	n.Children = kids
	return n
}

// randomTree builds a tree with up to maxNodes nodes, a random fan-out per
// node and depth up to maxDepth.
func randomTree(r *rand.Rand, maxNodes, maxDepth int) *data.Node {
	root := node("tld", 0)
	count := 1
	frontier := []*data.Node{root}
	for len(frontier) > 0 && count < maxNodes {
		n := frontier[0]
		frontier = frontier[1:]
		if n.Depth >= maxDepth {
			continue
		}
		k := r.Intn(8)
		if n.Depth == 0 {
			k = 1 + r.Intn(40)
		}
		for i := 0; i < k && count < maxNodes; i++ {
			c := node(fmt.Sprintf("%s.%d", n.Path, i), n.Depth+1)
			c.Path = fmt.Sprintf("%d.%s", i, n.Path)
			n.Children = append(n.Children, c)
			frontier = append(frontier, c)
			count++
		}
	}
	return root
}

func TestVerify_RandomTreesArePlanar(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 300; i++ {
		root := randomTree(r, 2+r.Intn(150), 1+r.Intn(6))
		l := Compute(root, DefaultOptions())
		if err := l.Verify(); err != nil {
			t.Fatalf("tree %d (%d nodes): %v", i, len(l.Nodes), err)
		}
	}
}

func TestVerify_EdgeCases(t *testing.T) {
	cases := map[string]*data.Node{
		"single node":  node("com", 0),
		"one child":    node("com", 0, node("a", 1)),
		"two children": node("com", 0, node("a", 1), node("b", 1)),
		"chain":        node("com", 0, node("a", 1, node("b", 2, node("c", 3, node("d", 4))))),
		"lopsided": node("com", 0,
			node("big", 1, node("1", 2), node("2", 2), node("3", 2), node("4", 2), node("5", 2), node("6", 2), node("7", 2)),
			node("small", 1)),
		"wide single subtree": node("com", 0, func() *data.Node {
			n := node("only", 1)
			for i := 0; i < 60; i++ {
				n.Children = append(n.Children, node(fmt.Sprint(i), 2))
			}
			return n
		}()),
	}
	for name, root := range cases {
		t.Run(name, func(t *testing.T) {
			l := Compute(root, DefaultOptions())
			if err := l.Verify(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The verifier must actually catch problems, or the tests above prove
// nothing.
func TestVerify_DetectsViolations(t *testing.T) {
	root := node("com", 0, node("a", 1, node("x", 2), node("y", 2)), node("b", 1, node("z", 2)))

	l := Compute(root, DefaultOptions())
	// Overlapping nodes.
	l.Nodes[2].X, l.Nodes[2].Y = l.Nodes[3].X+1, l.Nodes[3].Y
	if l.Verify() == nil {
		t.Error("overlapping nodes not detected")
	}

	l = Compute(root, DefaultOptions())
	// Swing a's comb arc across b's wedge so it crosses b's comb.
	for i := range l.Combs {
		if l.Nodes[l.Combs[i].Parent].Node.Label == "a" {
			l.Combs[i].ArcTo += 6
		}
	}
	if l.Verify() == nil {
		t.Error("crossing combs not detected")
	}
}

func TestSegsIntersect(t *testing.T) {
	p := func(x, y float64) Pt { return Pt{x, y} }
	cases := []struct {
		name       string
		a, b, c, d Pt
		want       bool
	}{
		{"proper crossing", p(0, 0), p(10, 10), p(0, 10), p(10, 0), true},
		{"disjoint parallel", p(0, 0), p(10, 0), p(0, 1), p(10, 1), false},
		{"collinear, gap between", p(0, 0), p(10, 0), p(11, 0), p(20, 0), false},
		{"collinear, overlapping", p(0, 0), p(10, 0), p(5, 0), p(20, 0), true},
		{"T touch", p(0, 0), p(10, 0), p(5, 0), p(5, 5), true},
		// Same ray at a non-axis angle, as a spoke and its continuation are:
		// floating-point noise must not read as a crossing.
		{"collinear diagonal, gap", Pt{17 * -0.8817, 17 * -0.4719}, Pt{531.3 * -0.8817, 531.3 * -0.4719},
			Pt{565.3 * -0.8817, 565.3 * -0.4719}, Pt{633.3 * -0.8817, 633.3 * -0.4719}, false},
	}
	for _, c := range cases {
		if got := segsIntersect(c.a, c.b, c.c, c.d); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestLabelText(t *testing.T) {
	leaf := &data.Node{Label: "www", Path: "www.example.com"}
	more := &data.Node{Label: "+more", Path: "example.com/+more", More: 12}
	inner := &data.Node{Label: "a-very-long-internal-label-part", Path: "x", Children: []*data.Node{leaf}}
	for n, want := range map[*data.Node]string{
		leaf:  "www.example.com",
		more:  "+12 more",
		inner: "a-very-long-internal-la…",
	} {
		if got := LabelText(n); got != want {
			t.Errorf("LabelText(%s) = %q, want %q", n.Path, got, want)
		}
	}
	long := &data.Node{Path: "0123456789012345678901234567890123456789.registered-domain.com"}
	got := []rune(LabelText(long))
	if len(got) != MaxLeafChars || string(got[len(got)-22:]) != "registered-domain.com" && string(got[len(got)-21:]) != "registered-domain.com" {
		t.Errorf("long leaf label %q: want %d chars ending in the registered domain", string(got), MaxLeafChars)
	}
}

// Internal labels must end before their comb's arc: the band is widened
// to fit them rather than truncating.
func TestRings_FitInnerLabels(t *testing.T) {
	long := "abcdefghijklmnopqrstuvwx" // MaxInnerChars
	root := node("com", 0, node(long, 1, node("a", 2, node("b", 3)), node("c", 2)))
	l := Compute(root, DefaultOptions())
	if err := l.Verify(); err != nil {
		t.Fatal(err)
	}
	p := l.Nodes[1]
	end := p.Radius + l.Opts.NodeRadius + InnerLabelGap + LabelWidth(long)
	if end > l.Mid(1)-InnerLabelEnd+1e-9 {
		t.Errorf("label ends at %.1f, past arc at %.1f", end, l.Mid(1))
	}
}
