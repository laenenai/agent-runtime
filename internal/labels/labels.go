// Package labels implements the sensitivity-label lattice of the Kin contract
// (README §3.1): an ordered level and a set of compartments.
//
// public < internal < confidential < restricted. A label A covers B when A's
// level is at least B's and A's compartments are a superset of B's. The join
// takes the higher level and the union of the compartments.
package labels

import (
	"fmt"
	"regexp"
	"sort"
)

// maxCompartments is the contract's per-label cap.
const maxCompartments = 32

// maxCompartmentLen is the contract's per-compartment byte cap.
const maxCompartmentLen = 64

var compartmentRE = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

var rank = map[string]int{
	"public":       0,
	"internal":     1,
	"confidential": 2,
	"restricted":   3,
}

// Label is a sensitivity level plus its compartments.
type Label struct {
	Level        string
	Compartments []string
}

// Parse validates a level and its compartments and returns the canonical
// label: compartments sorted and deduplicated.
func Parse(level string, comps []string) (Label, error) {
	if _, ok := rank[level]; !ok {
		return Label{}, fmt.Errorf("labels: unknown level %q", level)
	}
	if len(comps) > maxCompartments {
		return Label{}, fmt.Errorf("labels: %d compartments, maximum is %d", len(comps), maxCompartments)
	}
	seen := make(map[string]struct{}, len(comps))
	out := make([]string, 0, len(comps))
	for _, c := range comps {
		if len(c) > maxCompartmentLen || !compartmentRE.MatchString(c) {
			return Label{}, fmt.Errorf("labels: invalid compartment %q", c)
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	sort.Strings(out)
	return Label{Level: level, Compartments: out}, nil
}

// Covers reports whether a dominates b: its level is at least b's and its
// compartments contain b's.
func (a Label) Covers(b Label) bool {
	ra, ok := rank[a.Level]
	if !ok {
		return false
	}
	rb, ok := rank[b.Level]
	if !ok || ra < rb {
		return false
	}
	have := make(map[string]struct{}, len(a.Compartments))
	for _, c := range a.Compartments {
		have[c] = struct{}{}
	}
	for _, c := range b.Compartments {
		if _, ok := have[c]; !ok {
			return false
		}
	}
	return true
}

// Join returns the least label that covers both a and b. It fails closed: if
// either level is unknown, the joined level is restricted.
func (a Label) Join(b Label) Label {
	level := "restricted"
	ra, okA := rank[a.Level]
	rb, okB := rank[b.Level]
	if okA && okB {
		level = a.Level
		if rb > ra {
			level = b.Level
		}
	}
	seen := make(map[string]struct{}, len(a.Compartments)+len(b.Compartments))
	out := make([]string, 0, len(a.Compartments)+len(b.Compartments))
	for _, c := range append(append([]string{}, a.Compartments...), b.Compartments...) {
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	sort.Strings(out)
	return Label{Level: level, Compartments: out}
}
