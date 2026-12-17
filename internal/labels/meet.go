package labels

import "sort"

// Meet returns the greatest label that both a and b cover: the lower level and
// the compartments they share. It is the dual of Join, so using it for a ceiling
// never raises it. When one side is a narrower label, Meet returns that side;
// when neither covers the other, it keeps the tighter half of each.
//
// It fails closed toward the floor: if either level is unknown, the result is
// public with no compartments, because for a ceiling the safe direction is down
// (a restricted ceiling permits the most). Join stays fail-closed toward
// restricted, because raising a run's label must never lower it.
func Meet(a, b Label) Label {
	ra, okA := rank[a.Level]
	rb, okB := rank[b.Level]
	if !okA || !okB {
		return Label{Level: "public"}
	}

	level := a.Level
	if rb < ra {
		level = b.Level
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
