package radial

import (
	"fmt"
	"strings"

	"github.com/mehoggan/go_pihole_tree/internal/data"
)

// Label metrics shared by the layout (which makes room for labels) and the
// renderer (which draws them). Text is monospace.
const (
	FontSize  = 11.0
	CharWidth = 6.6 // advance per character at FontSize

	// MaxInnerChars caps a label beside an internal node's stem; ring
	// spacing grows to fit labels up to this length.
	MaxInnerChars = 24
	// MaxLeafChars caps a leaf's label (its full domain), shortened in the
	// middle so both the host part and the registered domain stay visible.
	MaxLeafChars = 48
)

// LabelText is the text drawn next to a non-root node:
//   - a leaf shows its full domain (e.g. "cdn.api.example.com"), since that
//     is the name the device actually looked up;
//   - an internal node shows its own label part (e.g. "api"), the full name
//     being readable from the leaves beneath it and the hover bar;
//   - a "+N more" node shows "+N more".
func LabelText(n *data.Node) string {
	switch {
	case n.More > 0:
		return fmt.Sprintf("+%d more", n.More)
	case n.Leaf():
		return middleEllipsis(strings.TrimSuffix(n.Path, "."), MaxLeafChars)
	default:
		return endEllipsis(n.Label, MaxInnerChars)
	}
}

// LabelWidth is the drawn width of s in user units.
func LabelWidth(s string) float64 { return float64(len([]rune(s))) * CharWidth }

func endEllipsis(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}

func middleEllipsis(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	head := (max - 1) / 3 // keep more of the right: the registered domain
	tail := max - 1 - head
	return string(r[:head]) + "…" + string(r[len(r)-tail:])
}
