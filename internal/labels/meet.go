package labels

import "sort"

// Meet returns the greatest label that both a and b cover: the lower level and
// the compartments they share. It is the dual of Join, so using it for a ceiling
// never raises it. When one side is a narrower label, Meet returns that side;
// when neither covers the other, it keeps the tighter half of each.
//
// It fails closed like Join: if either level is unknown, the level is
// restricted. Verified settings never reach that branch.
func Meet(a, b Label) Label {
	level := "restricted"
	ra, okA := rank[a.Level]
	rb, okB := rank[b.Level]
	if okA && okB {
		level = a.Level
		if rb < ra {
			level = b.Level
		}
	}

	inB := make(map[string]struct{}, len(b.Compartments))
	for _, c := range b.Compartments {
		inB[c] = struct{}{}
	}
	seen := make(map[string]struct{}, min(len(a.Compartments), len(b.Compartments)))
	out := make([]string, 0, min(len(a.Compartments), len(b.Compartments)))
	for _, c := range a.Compartments {
		if _, shared := inB[c]; !shared {
			continue
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	sort.Strings(out)
	return Label{Level: level, Compartments: out}
}
