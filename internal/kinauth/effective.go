package kinauth

import (
	"slices"
	"time"

	"github.com/laenenai/agent-runtime/internal/labels"
)

// Stricter returns the settings a running run must use: the settings it
// started with, with each member §2.8 names replaced by whichever of started
// and newest is stricter. A pure loosening leaves the started member in place,
// so it applies from the next run.
//
// The ceiling and the model policy are lattice meets: even when neither side
// covers the other, the run keeps the lower level, the shared compartments and
// the intersection of the choices. An effective model policy with no allowed
// classes permits nothing; the run must stop (fail closed) rather than treat an
// empty list as "every model".
//
// The identity members, iat, version, ctx and raw stay the run's own: the
// contract applies a ctx change from the next run, and the run is bound to the
// document Kin signed when it started. Callers that need the newest metadata
// read newest directly.
func Stricter(started, newest Settings) Settings {
	effective := started
	effective.Ceiling = labels.Meet(started.Ceiling, newest.Ceiling)
	effective.Limits = stricterLimits(started.Limits, newest.Limits)
	effective.ApprovalWaitSeconds = min(started.ApprovalWaitSeconds, newest.ApprovalWaitSeconds)
	effective.ApprovalHoldSeconds = min(started.ApprovalHoldSeconds, newest.ApprovalHoldSeconds)
	effective.ModelPolicy = intersectPolicy(started.ModelPolicy, newest.ModelPolicy)
	return effective
}

// stricterLimits takes the smaller value of each run limit.
func stricterLimits(started, newest Limits) Limits {
	return Limits{
		ModelCalls:         min(started.ModelCalls, newest.ModelCalls),
		Seconds:            min(started.Seconds, newest.Seconds),
		MaxApprovalsPerRun: min(started.MaxApprovalsPerRun, newest.MaxApprovalsPerRun),
		MaxRunSeconds:      min(started.MaxRunSeconds, newest.MaxRunSeconds),
	}
}

// Tightened reports whether any member of next is stricter than old (§2.8): a
// ceiling whose meet is below old, a smaller limit or approval bound, or a
// model policy whose intersection removes a choice. An equal member is not
// tighter, and a loosening is not tighter; an incomparable member that removes
// something is.
func Tightened(old, next Settings) bool {
	if !sameLabel(labels.Meet(old.Ceiling, next.Ceiling), old.Ceiling) {
		return true
	}
	ol, nl := old.Limits, next.Limits
	if nl.ModelCalls < ol.ModelCalls ||
		nl.Seconds < ol.Seconds ||
		nl.MaxApprovalsPerRun < ol.MaxApprovalsPerRun ||
		nl.MaxRunSeconds < ol.MaxRunSeconds {
		return true
	}
	if next.ApprovalWaitSeconds < old.ApprovalWaitSeconds ||
		next.ApprovalHoldSeconds < old.ApprovalHoldSeconds {
		return true
	}
	return !samePolicy(intersectPolicy(old.ModelPolicy, next.ModelPolicy), old.ModelPolicy)
}

// MaxRunEnd is the instant a run issued at msgIAT must stop: the message token's
// iat plus the smaller of the two settings' max_run_seconds (§2.9).
func MaxRunEnd(msgIAT int64, started, newest Settings) time.Time {
	maxRun := min(started.Limits.MaxRunSeconds, newest.Limits.MaxRunSeconds)
	return time.Unix(msgIAT, 0).Add(time.Duration(maxRun) * time.Second)
}

// intersectPolicy returns the policy that allows exactly the choices both a and
// b allow. An empty allowed_models list means every alias of the allowed
// classes, so it is the wider side of that intersection. When the intersection
// allows no class or no model, the result has no allowed classes: that is the
// fail-closed marker for "nothing is allowed", and the run must stop.
func intersectPolicy(a, b ModelPolicy) ModelPolicy {
	classes := intersectStrings(a.AllowedClasses, b.AllowedClasses)
	if len(classes) == 0 {
		return ModelPolicy{}
	}
	models := intersectModels(a.AllowedModels, b.AllowedModels)
	if len(a.AllowedModels) > 0 && len(b.AllowedModels) > 0 && len(models) == 0 {
		return ModelPolicy{}
	}
	return ModelPolicy{AllowedClasses: classes, AllowedModels: models}
}

// intersectModels intersects the allowed model lists. An empty list is every
// alias, so it absorbs into the other list rather than emptying the result.
func intersectModels(a, b []string) []string {
	switch {
	case len(a) == 0:
		return slices.Clone(b)
	case len(b) == 0:
		return slices.Clone(a)
	default:
		return intersectStrings(a, b)
	}
}

// intersectStrings returns the members of a that are also in b, in a's order.
func intersectStrings(a, b []string) []string {
	out := make([]string, 0, min(len(a), len(b)))
	for _, value := range a {
		if slices.Contains(b, value) {
			out = append(out, value)
		}
	}
	return out
}

// samePolicy reports whether a and b allow the same choices, treating the
// class and model lists as sets.
func samePolicy(a, b ModelPolicy) bool {
	return sameSet(a.AllowedClasses, b.AllowedClasses) &&
		sameSet(a.AllowedModels, b.AllowedModels)
}

// sameSet reports whether a and b hold the same members, in any order. Two
// empty lists are equal; one empty list is not a non-empty list, which keeps
// "all models" distinct from a named set.
func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, value := range a {
		if !slices.Contains(b, value) {
			return false
		}
	}
	return true
}

// sameLabel reports whether two labels are the same level and the same
// compartment set. Compartments are canonical after verification, but a direct
// construction need not sort them.
func sameLabel(a, b labels.Label) bool {
	return a.Level == b.Level && sameSet(a.Compartments, b.Compartments)
}
