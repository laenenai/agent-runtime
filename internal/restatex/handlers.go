package restatex

import (
	"time"

	restate "github.com/restatedev/sdk-go"
)

// Handler is one handler's registration options: whether the ingress may
// invoke it, and its invocation retry policy. Every handler the runtime
// registers states both, so nothing falls back to Restate's server default
// (500 ms doubling to 1 minute, 70 attempts, then a silent pause).
type Handler struct {
	// Public lets the ingress invoke the handler. Only a handler that a
	// process outside a Restate invocation calls through the ingress is
	// public; every other handler is reachable only from Restate contexts.
	Public bool
	// Retry is the handler's invocation retry policy, from KillAfter or
	// PauseAfter.
	Retry restate.HandlerOption
}

// Configure applies handlers to def and returns it. It sets the ingress
// visibility explicitly (public or private) on every listed handler. A handler
// of def that handlers does not list keeps no options; the runtime's
// registration test fails on it.
func Configure(def restate.ServiceDefinition, handlers map[string]Handler) restate.ServiceDefinition {
	for name, h := range handlers {
		opts := []restate.HandlerOption{restate.WithIngressPrivate(!h.Public)}
		if h.Retry != nil {
			opts = append(opts, h.Retry)
		}
		def = def.ConfigureHandler(name, opts...)
	}
	return def
}

// retryFactor is the growth of every policy's retry interval.
const retryFactor = 2

// KillAfter retries an invocation from initial, doubling to maxInterval, and
// kills it after attempts attempts. Use it only where dropping the work is
// safe: a read with no side effect, or work its caller or a sweeper redoes.
func KillAfter(initial, maxInterval time.Duration, attempts uint) restate.HandlerOption {
	return restate.WithInvocationRetryPolicy(
		restate.WithInitialRetryInterval(initial),
		restate.WithRetryIntervalFactor(retryFactor),
		restate.WithMaxRetryInterval(maxInterval),
		restate.WithMaxRetryAttempts(attempts),
		restate.KillOnMaxAttempts(),
	)
}

// PauseAfter retries an invocation from initial, doubling to maxInterval, and
// pauses it after attempts attempts, keeping its journal and state so an
// operator can resume it once the cause is fixed. A paused invocation is never
// silent: PausedInvocationsQuery lists it, and the runbook
// (docs/runbooks/restate-handlers.md) says what to alert on.
func PauseAfter(initial, maxInterval time.Duration, attempts uint) restate.HandlerOption {
	return restate.WithInvocationRetryPolicy(
		restate.WithInitialRetryInterval(initial),
		restate.WithRetryIntervalFactor(retryFactor),
		restate.WithMaxRetryInterval(maxInterval),
		restate.WithMaxRetryAttempts(attempts),
		restate.PauseOnMaxAttempts(),
	)
}

// The pause policy shared by the handlers whose work must never be dropped:
// 500 ms doubling to 1 minute, 70 attempts (a little over an hour), then
// pause. These are Restate's server defaults, now stated per handler so the
// choice is visible in the registration and paired with an alert.
const (
	pauseInitial     = 500 * time.Millisecond
	pauseMaxInterval = time.Minute
	pauseAttempts    = 70
)

// PauseAfterAnHour is PauseAfter with the shared pause parameters.
func PauseAfterAnHour() restate.HandlerOption {
	return PauseAfter(pauseInitial, pauseMaxInterval, pauseAttempts)
}

// The kill policy shared by the read-only handlers: 200 ms doubling to 5
// seconds, 10 attempts (about half a minute), then kill. A read has no side
// effect, and its caller sees the failure and reads again.
const (
	readInitial     = 200 * time.Millisecond
	readMaxInterval = 5 * time.Second
	readAttempts    = 10
)

// KillReadAfterRetries is KillAfter with the shared read parameters.
func KillReadAfterRetries() restate.HandlerOption {
	return KillAfter(readInitial, readMaxInterval, readAttempts)
}

// PausedInvocationsQuery is the SQL (Restate's admin /query API, or
// `restate sql`) that counts the paused invocations per handler. Any row is an
// alert: an invocation ran out of its retries and waits for an operator.
const PausedInvocationsQuery = "SELECT target_service_name, target_handler_name, count(*) AS paused " +
	"FROM sys_invocation WHERE status = 'paused' GROUP BY target_service_name, target_handler_name"
