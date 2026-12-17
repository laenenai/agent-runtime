package kinauth

import (
	"time"
)

// Stricter returns the settings a running run must use: the settings it
// started with, with each member §2.8 names replaced by whichever of started
// and newest is stricter. A member of newest that is not stricter (a loosening)
// leaves the started member in place, so a loosening applies from the next run.
//
// The identity members, iat, version, ctx and raw stay the run's own: the
// contract applies a ctx change from the next run, and the run is bound to the
// document Kin signed when it started. Callers that need the newest metadata
// read newest directly.
func Stricter(started, newest Settings) Settings {
	effective := started
	if started.Ceiling.Covers(newest.Ceiling) {
		effective.Ceiling = newest.Ceiling
	}
	effective.Limits = stricterLimits(started.Limits, newest.Limits)
	effective.ApprovalWaitSeconds = min(started.ApprovalWaitSeconds, newest.ApprovalWaitSeconds)
	effective.ApprovalHoldSeconds = min(started.ApprovalHoldSeconds, newest.ApprovalHoldSeconds)
	if policyCovers(started.ModelPolicy, newest.ModelPolicy) {
		effective.ModelPolicy = newest.ModelPolicy
	}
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
// covered ceiling, a smaller limit or approval bound, or a model policy that
// allows a subset. An equal member is not tighter.
func Tightened(old, next Settings) bool {
	if old.Ceiling.Covers(next.Ceiling) && !next.Ceiling.Covers(old.Ceiling) {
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
	return policyCovers(old.ModelPolicy, next.ModelPolicy) &&
		!policyCovers(next.ModelPolicy, old.ModelPolicy)
}

// MaxRunEnd is the instant a run issued at msgIAT must stop: the message token's
// iat plus the smaller of the two settings' max_run_seconds (§2.9).
func MaxRunEnd(msgIAT int64, started, newest Settings) time.Time {
	maxRun := min(started.Limits.MaxRunSeconds, newest.Limits.MaxRunSeconds)
	return time.Unix(msgIAT, 0).Add(time.Duration(maxRun) * time.Second)
}

// policyCovers reports whether wide allows every class and model that narrow
// allows, which is what makes narrow the tighter policy. An empty allowed_models
// list means every alias of the allowed classes, so it is wider than any list.
func policyCovers(wide, narrow ModelPolicy) bool {
	for _, class := range narrow.AllowedClasses {
		if !containsString(wide.AllowedClasses, class) {
			return false
		}
	}
	if len(wide.AllowedModels) == 0 {
		return true
	}
	if len(narrow.AllowedModels) == 0 {
		return false
	}
	for _, model := range narrow.AllowedModels {
		if !containsString(wide.AllowedModels, model) {
			return false
		}
	}
	return true
}

// containsString reports whether values contains want.
func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
