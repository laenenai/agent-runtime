package main

import (
	"sort"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
)

// publicHandlers is every handler the ingress may invoke: each has a caller
// outside a Restate invocation (cmd/apigw, cmd/bridge, or the runtime's own
// sweeper, in-flight stopper and ops scanner). Every other registered handler
// must be ingress-private. docs/runbooks/restate-handlers.md is the same list
// with the reasons.
var publicHandlers = []string{
	"AppControl/Cancel",
	"AppControl/EndThread",
	"ApprovalDeliveryGate/Deliver",
	"RunGate/Abandon",
	"RunGate/Cancel",
	"RunSignalsGate/QueueState",
	"RunSignalsGate/Transition",
	"SandboxGate/DeliverResult",
	"SandboxGate/GetAssignment",
	"SandboxGate/StopCommand",
	"ThreadGate/Capabilities",
	"ThreadGate/Claim",
	"ThreadGate/CreateThread",
	"ThreadGate/End",
	"ThreadGate/Owner",
	"ThreadGate/PutSettings",
	"ThreadGate/Send",
	"ThreadGate/Settings",
}

func testRestateServices() restateServices {
	return restateServices{
		Run:              &agent.RunWorkflow{},
		RunGate:          &agent.RunGate{},
		Thread:           &agent.ThreadObject{},
		ThreadIndex:      &agent.ThreadIndexObject{},
		ThreadGate:       &agent.ThreadGate{},
		Signals:          &runsignals.Object{},
		SignalsGate:      &runsignals.Gate{},
		SignalDelivery:   &runsignals.Delivery{},
		SignalAudit:      &runsignals.AuditService{},
		ApprovalDelivery: &agent.ApprovalDelivery{},
		ApprovalGate:     &agent.ApprovalDeliveryGate{},
		AppControl:       &agent.AppControl{},
		Sandbox:          &session.Object{},
		SandboxGate:      &session.Gate{},
	}
}

// TestRestateHandlersHaveExplicitPolicy (R3 Task 16): every handler the
// runtime registers states its invocation retry policy with an explicit end
// (kill or pause after a bounded number of attempts), so none falls back to
// Restate's server default and sits paused silently.
func TestRestateHandlersHaveExplicitPolicy(t *testing.T) {
	t.Parallel()
	defs := restateDefinitions(testRestateServices())
	count := 0
	for _, def := range defs {
		for name, h := range def.Handlers() {
			count++
			p := h.GetOptions().InvocationRetryPolicy
			id := def.Name() + "/" + name
			switch {
			case p == nil:
				t.Errorf("%s: no invocation retry policy", id)
			case p.OnMaxAttempts == nil:
				t.Errorf("%s: retry policy does not say kill or pause", id)
			case p.MaxAttempts == nil || *p.MaxAttempts <= 0:
				t.Errorf("%s: retry policy has no attempt bound", id)
			case p.InitialInterval == nil || p.MaxInterval == nil || p.ExponentiationFactor == nil:
				t.Errorf("%s: retry policy leaves an interval to the server default", id)
			}
		}
	}
	if count < len(publicHandlers) {
		t.Fatalf("only %d handlers registered", count)
	}
}

// TestRestateHandlersIngressVisibility (R3 Task 16): exactly the handlers in
// publicHandlers answer the ingress; every other one is ingress-private, and
// none leaves the choice unset.
func TestRestateHandlersIngressVisibility(t *testing.T) {
	t.Parallel()
	want := map[string]bool{}
	for _, id := range publicHandlers {
		want[id] = true
	}
	var public []string
	for _, def := range restateDefinitions(testRestateServices()) {
		for name, h := range def.Handlers() {
			id := def.Name() + "/" + name
			private := h.GetOptions().IngressPrivate
			if private == nil {
				t.Errorf("%s: ingress visibility is not set", id)
				continue
			}
			if !*private {
				public = append(public, id)
			}
		}
	}
	sort.Strings(public)
	if got, exp := strings.Join(public, "\n"), strings.Join(publicHandlers, "\n"); got != exp {
		t.Fatalf("public handlers:\n%s\nwant:\n%s", got, exp)
	}
	for _, id := range []string{
		"RunSignals/Enqueue", "RunSignals/Head", "RunSignals/Ack", "RunSignals/Fail", "RunSignals/Drop", "RunSignals/TransitionInternal", "RunSignals/Rearm", "RunSignalDelivery/Attempt",
		"Thread/Send", "Thread/End", "Thread/CreateThread", "Thread/PutSettings", "ThreadIndex/Claim",
		// R3 Task 16c: no read, result or stop path of a sandbox session is
		// reachable from the ingress except through the signed SandboxGate.
		"SandboxSession/GetAssignment", "SandboxSession/RelayView", "SandboxSession/ImageView",
		"SandboxSession/DeliverResult", "SandboxSession/CancelCommand", "SandboxSession/StopCommand",
		"SandboxSession/MarkExpired", "SandboxSession/Interrupt",
		// R3 Task 16g: public means signed, reads included. Each of these is
		// reachable from the ingress only through its signed gate.
		"Run/Cancel", "Run/Abandon", "ApprovalDelivery/Deliver", "Thread/Capabilities", "Thread/Settings",
		"ThreadIndex/Owner", "RunSignals/QueueState",
	} {
		if want[id] {
			t.Fatalf("%s must be ingress-private", id)
		}
	}
}

// TestRestateDefinitionsHaveNoTestRelay (R3 Task 16, M1): the test-only relay,
// which calls any handler on the ingress's behalf, is never a production
// definition. (depguard also keeps internal/testenv out of non-test files.)
func TestRestateDefinitionsHaveNoTestRelay(t *testing.T) {
	t.Parallel()
	for _, def := range restateDefinitions(testRestateServices()) {
		if def.Name() == "TestRelay" {
			t.Fatal("the runtime registers the test-only TestRelay service")
		}
	}
}

// killedHandlers is every handler whose retry policy kills. A killed callee is
// a terminal error in a Restate caller that waits on it, so a kill policy is
// only for work its caller redoes: the gate reads only the ingress calls
// (ThreadGate/Capabilities, Settings and Owner, RunSignalsGate/QueueState,
// SandboxGate/GetAssignment), Run/Run's own long policy, RunGate/Cancel, and
// the AppControl handlers (the app re-signs, contract P-4). Result delivery is
// also safe to kill after one attempt: the bridge NAKs transient failures and
// redelivers them with backoff, rather than losing the NATS message. Every read another
// handler calls (RunSignals/Head and QueueState, Thread/Settings and
// Capabilities, ThreadIndex/Owner, the SandboxSession reads) pauses instead,
// and so does Run/Cancel, which does a held run's durable cancel itself
// (R3 Task 16i).
var killedHandlers = []string{
	"AppControl/Cancel",
	"AppControl/EndThread",
	"Run/Run",
	"RunGate/Cancel",
	"RunSignalsGate/QueueState",
	"SandboxGate/DeliverResult",
	"SandboxGate/GetAssignment",
	"SandboxSession/DeliverResult",
	"SandboxSession/MarkExpired",
	"ThreadGate/Capabilities",
	"ThreadGate/Owner",
	"ThreadGate/Settings",
}

// TestRestateHandlersKillOnlyWhereSafe (R3 Task 16, I1): exactly the handlers
// in killedHandlers kill on exhaustion; every other one pauses.
func TestRestateHandlersKillOnlyWhereSafe(t *testing.T) {
	t.Parallel()
	var killed []string
	for _, def := range restateDefinitions(testRestateServices()) {
		for name, h := range def.Handlers() {
			p := h.GetOptions().InvocationRetryPolicy
			if p != nil && p.OnMaxAttempts != nil && *p.OnMaxAttempts == "KILL" {
				killed = append(killed, def.Name()+"/"+name)
			}
		}
	}
	sort.Strings(killed)
	if got, exp := strings.Join(killed, "\n"), strings.Join(killedHandlers, "\n"); got != exp {
		t.Fatalf("handlers that kill:\n%s\nwant:\n%s", got, exp)
	}
}
