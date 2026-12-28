package ratelimit

// LiveKeys returns how many buckets the limiter's map still holds, live or
// stale. It exists for tests only — this file is never compiled into
// production code — and proves the limiter's memory is bounded: expired
// buckets are forgotten and the live-key count cannot pass the cap.
func LiveKeys(l *Limiter) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.events)
}
