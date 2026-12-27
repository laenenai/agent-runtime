package domain

import "time"

// MaxStopDuration is the longest timed stop: 30 days.
const MaxStopDuration = 30 * 24 * time.Hour

// StopTarget identifies one full stop target; empty hash/space fields mean all.
type StopTarget struct {
	Name  QualifiedName
	Hash  SkillHash
	Space string
}

// StopAction is one stop or resume decision.
type StopAction string

// Stop decision actions.
const (
	ActionStop   StopAction = "stop"
	ActionResume StopAction = "resume"
)

// Stop is an issuer/tenant-scoped decision at a particular sequence.
type Stop struct {
	Issuer    Issuer
	Tenant    Tenant
	Target    StopTarget
	Action    StopAction
	Seq       int64
	Reason    string
	Decided   time.Time
	Duration  time.Duration
	DecidedBy string
}

// InEffect reports a stop decision that has not expired. Exact end is expired.
func (s Stop) InEffect(now time.Time) bool {
	return s.Action == ActionStop && (s.Duration == 0 || now.Before(s.Decided.Add(s.Duration)))
}

// Covers reports whether the full target covers a version and caller space.
func (s Stop) Covers(name QualifiedName, hash SkillHash, space string) bool {
	return s.Target.Name == name &&
		(s.Target.Hash == "" || s.Target.Hash == hash) &&
		(s.Target.Space == "" || s.Target.Space == space)
}
