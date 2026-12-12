package render

import (
	"strings"
	"testing"

	"github.com/mehoggan/go_pihole_tree/internal/data"
	"github.com/mehoggan/go_pihole_tree/internal/radial"
)

func TestSVG_CountsInsideNodesAndFlaggedRed(t *testing.T) {
	bad := &data.Node{Label: "bad", Path: "bad.com", Depth: 1, Hits: 1234, Flagged: 1234}
	ok := &data.Node{Label: "ok<&>", Path: "ok<&>.com", Depth: 1, Hits: 7}
	root := &data.Node{Label: "com", Path: "com", Hits: 1241, Flagged: 1234, Children: []*data.Node{bad, ok}}
	svg := SVG(radial.Compute(root, radial.DefaultOptions()))

	for _, want := range []string{">1.2k</text>", ">7</text>", `fill="` + colFlagged + `"`, "ok&lt;&amp;&gt;.com", "bad.com\n1234 queries", `data-d="bad.com"`, ">.com</text>"} {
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

func TestSVG_LabelsAreReadable(t *testing.T) {
	leaf := &data.Node{Label: "abeeop3aaaaaaaamaaaaaaaaaaaaa", Path: "abeeop3aaaaaaaamaaaaaaaaaaaaa.cbr.cf-embedded.web.us-east-1.prod.diagnostic.networking.aws.dev", Depth: 3, Hits: 1}
	inner := &data.Node{Label: "diagnostic-networking", Path: "diagnostic-networking.aws.dev", Depth: 2, Hits: 1, Children: []*data.Node{leaf}}
	aws := &data.Node{Label: "aws", Path: "aws.dev", Depth: 1, Hits: 1, Children: []*data.Node{inner}}
	root := &data.Node{Label: "dev", Path: "dev", Hits: 1, Children: []*data.Node{aws}}
	l := radial.Compute(root, radial.DefaultOptions())
	if err := l.Verify(); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	svg := SVG(l)
	for _, want := range []string{
		">diagnostic-networking</text>", // internal label not truncated
		">.dev</text>",                  // root labelled
		">abeeop3aaaaaaaa…od.diagnostic.networking.aws.dev</text>", // leaf: full domain, middle-shortened
		`data-d="abeeop3aaaaaaaamaaaaaaaaaaaaa.cbr.cf-embedded.web.us-east-1.prod.diagnostic.networking.aws.dev"`,
	} {
		if !strings.Contains(svg, want) {
			t.Errorf("svg missing %q", want)
		}
	}
}
