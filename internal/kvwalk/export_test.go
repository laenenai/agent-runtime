package kvwalk

import "time"

// SetFetchWaitForTest sets how long one fetch waits for messages, standing in
// for a slow server, and returns a function restoring it.
func SetFetchWaitForTest(d time.Duration) func() {
	prev := fetchWait
	fetchWait = d
	return func() { fetchWait = prev }
}
