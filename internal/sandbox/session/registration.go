package session

import (
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/restatex"
)

// sessionStateRetryPolicy is the policy of the SandboxSession handlers that
// change the session (Ensure, Do, Archive, Interrupt, SetIdleTimeout, Expire,
// MarkExpired, Destroy): pause after about an hour. A kill part-way through
// would leave a VM the session no longer knows of, a workspace never archived
// or a timer generation out of step, and nothing redoes any of them. A paused
// one keeps the object's lock, so later calls for the same sandbox queue
// behind it; PausedInvocationsQuery shows it.
func sessionStateRetryPolicy() restate.HandlerOption { return restatex.PauseAfterAnHour() }

// sessionReadRetryPolicy is GetAssignment's policy: kill after about half a
// minute. It reads the assignment and changes nothing; the bridge and the
// in-flight stopper see the failure and read again.
func sessionReadRetryPolicy() restate.HandlerOption { return restatex.KillReadAfterRetries() }

// Definition is the SandboxSession object as the runtime registers it and its
// retry policy per handler. The bridge calls GetAssignment and MarkExpired and
// the runtime's in-flight stopper calls GetAssignment and Interrupt through
// the ingress; every other handler is called only by a run or a thread, or by
// the session's own timer, so it is private.
func Definition(o *Object) restate.ServiceDefinition {
	return restatex.Configure(restate.Reflect(o), map[string]restatex.Handler{
		"GetAssignment":  {Public: true, Retry: sessionReadRetryPolicy()},
		"MarkExpired":    {Public: true, Retry: sessionStateRetryPolicy()},
		"Interrupt":      {Public: true, Retry: sessionStateRetryPolicy()},
		"Ensure":         {Retry: sessionStateRetryPolicy()},
		"Do":             {Retry: sessionStateRetryPolicy()},
		"Archive":        {Retry: sessionStateRetryPolicy()},
		"SetIdleTimeout": {Retry: sessionStateRetryPolicy()},
		"Expire":         {Retry: sessionStateRetryPolicy()},
		"Destroy":        {Retry: sessionStateRetryPolicy()},
	})
}
