package domain

import "time"

// CanonicalTime normalizes all stored times to UTC microsecond precision.
func CanonicalTime(t time.Time) time.Time {
	return t.UTC().Truncate(time.Microsecond)
}
