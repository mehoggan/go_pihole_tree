package render

import (
	"strings"
	"testing"

	"github.com/mehoggan/go_pihole_tree/internal/data"
	"github.com/mehoggan/go_pihole_tree/internal/radial"
)

func TestSVG_CountsInsideNodesAndFlaggedRed(t *testing.T) {
	bad := &data.Node{Label: "bad", Path: "bad.com", Depth: 1, Hits: 1234, Flagged: 1234}
	ok := &data.Node{Label: "ok<&>", Path: "ok.com", Depth: 1, Hits: 7}
	root := &data.Node{Label: "com", Path: "com", Hits: 1241, Flagged: 1234, Children: []*data.Node{bad, ok}}
	svg := SVG(radial.Compute(root, radial.DefaultOptions()))

	for _, want := range []string{">1.2k</text>", ">7</text>", `fill="` + colFlagged + `"`, "ok&lt;&amp;&gt;", "bad.com\n1234 queries"} {
		if !strings.Contains(svg, want) {
			t.Errorf("svg missing %q", want)
		}
	}
	if strings.Contains(svg, "ok<&>") {
		t.Error("label not escaped")
	}
}

func TestShort(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1.0k", 12345: "12k", 2500000: "2.5M"} {
		if got := short(n); got != want {
			t.Errorf("short(%d) = %q, want %q", n, got, want)
		}
	}
}
