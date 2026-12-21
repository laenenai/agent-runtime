package runsignals

import (
	"context"
	"errors"
	"net/http"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/callerauth"
)

// GateServiceName is the public gate in front of RunSignals/TransitionInternal.
const GateServiceName = "RunSignalsGate"

// TransitionAudience is the aud of a caller token for the gate's Transition.
var TransitionAudience = callerauth.Audience(GateServiceName, "Transition")

// QueueStateAudience is the aud of a caller token for the gate's QueueState
// read (R3 Task 16g): the runtime's ops scanner, runtime-internal only.
var QueueStateAudience = callerauth.Audience(GateServiceName, "QueueState")

// GateQueueInput names the RunSignals object whose queue state the gate
// reads; the caller token's key claim is ObjectKey.
type GateQueueInput struct {
	ObjectKey string `json:"object_key"`
}

// CallerKey is the target object (restatex.CallerKeyed).
func (in GateQueueInput) CallerKey() string { return in.ObjectKey }

// errBindingRefused refuses a caller-supplied Binding on a non-creation
// transition through the gate: only the run supplies its binding, through
// TransitionInternal.
var errBindingRefused = restate.ToTerminalError(errors.New("run signals: a binding is not accepted on this transition"), restate.WithErrorCode(http.StatusBadRequest))

// afterGateVerifyForTest runs after the gate's caller check. It exists only
// in the test binary.
var afterGateVerifyForTest func() error

// GateInput is one transition a caller outside Restate asks for: the
// RunSignals object key it targets and the transition. The caller token's
// key claim is ObjectKey.
type GateInput struct {
	ObjectKey  string          `json:"object_key"`
	Transition TransitionInput `json:"transition"`
}

// CallerKey is the key the caller token names: the target object
// (restatex.CallerKeyed).
func (in GateInput) CallerKey() string { return in.ObjectKey }

// Gate is the public, unkeyed RunSignalsGate service. It is how the gateway
// and the runtime's own goroutines (hold sweeper, capability-expiry watcher,
// in-flight stopper) move an approval record.
//
// Verification happens at admission: the gate is unkeyed, so it never waits
// on an object lock, and a genuine token is checked within its 60 s life even
// when the RunSignals object is busy. The forwarded call to
// RunSignals/TransitionInternal then waits on the lock as long as it must.
type Gate struct {
	// Callers verifies the signed caller. Nil refuses every call (fail
	// closed).
	Callers *callerauth.Verifier
}

// ServiceName pins the registered service name.
func (g *Gate) ServiceName() string { return GateServiceName }

// Transition requires a signed caller listed for RunSignalsGate/Transition
// whose token names in.ObjectKey (verified once, in a journaled step; every
// refusal is the same opaque error), refuses a caller-supplied Binding on a
// non-creation transition, and forwards to RunSignals/TransitionInternal.
func (g *Gate) Transition(ctx restate.Context, in GateInput) (TransitionResult, error) {
	if err := callerauth.Require(ctx, g.Callers, TransitionAudience, in.ObjectKey); err != nil {
		return TransitionResult{}, err
	}
	if afterGateVerifyForTest != nil {
		if err := afterGateVerifyForTest(); err != nil {
			return TransitionResult{}, err
		}
	}
	if _, _, err := parseObjectKey(in.ObjectKey); err != nil {
		return TransitionResult{}, err
	}
	if in.Transition.Binding != nil && in.Transition.From != "" && in.Transition.From != StateNone {
		return TransitionResult{}, errBindingRefused
	}
	return restate.Object[TransitionResult](ctx, "RunSignals", in.ObjectKey, "TransitionInternal").Request(in.Transition)
}

// QueueState requires a signed caller listed for RunSignalsGate/QueueState
// whose token names in.ObjectKey, then reads the private
// RunSignals/QueueState (presence and length only).
func (g *Gate) QueueState(ctx restate.Context, in GateQueueInput) (QueueState, error) {
	if err := callerauth.Require(ctx, g.Callers, QueueStateAudience, in.ObjectKey); err != nil {
		return QueueState{}, err
	}
	if _, _, err := parseObjectKey(in.ObjectKey); err != nil {
		return QueueState{}, err
	}
	return restate.Object[QueueState](ctx, "RunSignals", in.ObjectKey, "QueueState").Request(restate.Void{})
}

// CallQueueState reads the queue state of the RunSignals object objKey
// through the gate.
func CallQueueState(ctx context.Context, c Caller, objKey string, out *QueueState) error {
	return c.Call(ctx, GateServiceName, "", "QueueState", GateQueueInput{ObjectKey: objKey}, out)
}

// CallTransition asks the gate for one transition on the RunSignals object
// objKey. The ingress signs it with the process's caller key.
func CallTransition(ctx context.Context, c Caller, objKey string, in TransitionInput, out *TransitionResult) error {
	return c.Call(ctx, GateServiceName, "", "Transition", GateInput{ObjectKey: objKey, Transition: in}, out)
}
