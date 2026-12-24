package session

import (
	"context"
	"errors"
	"net/http"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

// GateServiceName is the public gate in front of the SandboxSession handlers
// that callers outside Restate need: the bridge's result delivery and frame
// relay read, and the in-flight stopper's command stop.
const GateServiceName = "SandboxGate"

// The audiences of the gate's handlers: a caller token names one of them.
// DeliverResult and GetAssignment are the bridge's alone, StopCommand the
// runtime's (cmd/runtime refuses a production registry that lists another
// caller for them).
var (
	DeliverResultAudience = callerauth.Audience(GateServiceName, "DeliverResult")
	GetAssignmentAudience = callerauth.Audience(GateServiceName, "GetAssignment")
	StopCommandAudience   = callerauth.Audience(GateServiceName, "StopCommand")
)

// GateResult is one node result the bridge delivers: the session and node
// its result subject named, and the result. The caller token's key claim is
// SessionID.
type GateResult struct {
	SessionID string       `json:"session_id"`
	NodeID    string       `json:"node_id"`
	Result    proto.Result `json:"result"`
}

// CallerKey is the key the caller token names (restatex.CallerKeyed).
func (in GateResult) CallerKey() string { return in.SessionID }

// GateSession names one session: the command to stop, or the assignment to
// read. The caller token's key claim is SessionID.
type GateSession struct {
	SessionID string `json:"session_id"`
}

// CallerKey is the key the caller token names (restatex.CallerKeyed).
func (in GateSession) CallerKey() string { return in.SessionID }

// Gate is the public, unkeyed SandboxGate service. It verifies the signed
// caller at admission (it never waits on a session's lock, so a genuine token
// is checked within its 60 s life) and forwards to an ingress-private
// SandboxSession handler.
type Gate struct {
	// Callers verifies the signed caller. Nil refuses every call (fail
	// closed).
	Callers *callerauth.Verifier
}

// ServiceName pins the registered service name.
func (g *Gate) ServiceName() string { return GateServiceName }

// DeliverResult requires a caller listed for SandboxGate/DeliverResult (the
// bridge) whose token names in.SessionID, then forwards the result: an expiry
// to SandboxSession/MarkExpired, anything else to SandboxSession/DeliverResult.
// Both verify the result against the session's assignment inside Restate.
func (g *Gate) DeliverResult(ctx restate.Context, in GateResult) error {
	if err := callerauth.Require(ctx, g.Callers, DeliverResultAudience, in.SessionID); err != nil {
		return err
	}
	if !natsx.ValidID(in.SessionID) || !natsx.ValidID(in.NodeID) {
		return errResultRefused
	}
	handler := "DeliverResult"
	if in.Result.Kind == proto.ResultExpired {
		handler = "MarkExpired"
	}
	_, err := restate.Object[restate.Void](ctx, "SandboxSession", in.SessionID, handler).
		Request(DeliverInput{NodeID: in.NodeID, Result: in.Result})
	if err == nil {
		return nil
	}
	if terminal := restate.AsTerminalError(err); terminal != nil &&
		(terminal.Code() == http.StatusConflict || terminal.Code() == http.StatusUnprocessableEntity) {
		return err
	}
	// Restate caches this terminal 503 like an integrity refusal. The bridge
	// receives its retryable status and NAKs; CallDeliverResult deliberately
	// retries this status without the idempotency key.
	return restate.ToTerminalError(errors.New("sandbox result delivery unavailable"), restate.WithErrorCode(http.StatusServiceUnavailable))
}

// GetAssignment requires a caller listed for SandboxGate/GetAssignment (the
// bridge) whose token names in.SessionID, and answers the session's relay
// view: node, status and tenant key, nothing else.
func (g *Gate) GetAssignment(ctx restate.Context, in GateSession) (RelayView, error) {
	if err := callerauth.Require(ctx, g.Callers, GetAssignmentAudience, in.SessionID); err != nil {
		return RelayView{}, err
	}
	if !natsx.ValidID(in.SessionID) {
		return RelayView{}, restate.TerminalErrorf("sandbox session id: %v", natsx.ErrInvalidID)
	}
	return restate.Object[RelayView](ctx, "SandboxSession", in.SessionID, "RelayView").Request(restate.Void{})
}

// StopCommand requires a caller listed for SandboxGate/StopCommand (the
// runtime's in-flight stopper) whose token names in.SessionID, then forwards
// to SandboxSession/StopCommand.
func (g *Gate) StopCommand(ctx restate.Context, in GateSession) error {
	if err := callerauth.Require(ctx, g.Callers, StopCommandAudience, in.SessionID); err != nil {
		return err
	}
	if !natsx.ValidID(in.SessionID) {
		return restate.TerminalErrorf("sandbox session id: %v", natsx.ErrInvalidID)
	}
	_, err := restate.Object[restate.Void](ctx, "SandboxSession", in.SessionID, "StopCommand").Request(restate.Void{})
	return err
}

// Caller is the slice of the ingress client the gate's callers need; the
// ingress signs each call with the process's caller key.
type Caller interface {
	Call(ctx context.Context, service, key, handler string, in, out any) error
	CallIdempotent(ctx context.Context, service, key, handler, idempotencyKey string, in, out any) error
}

// CallDeliverResult delivers one node result through the gate. A non-empty
// idempotencyKey makes Restate retain the first terminal answer per key. A cached
// transient 503 is the exception: it is deliberately executed afresh without
// the key; cached success, 409 and integrity 422 answers are returned unchanged.
func CallDeliverResult(ctx context.Context, c Caller, idempotencyKey, sid, nodeID string, r proto.Result) error {
	in := GateResult{SessionID: sid, NodeID: nodeID, Result: r}
	if idempotencyKey == "" {
		return c.Call(ctx, GateServiceName, "", "DeliverResult", in, nil)
	}
	err := c.CallIdempotent(ctx, GateServiceName, "", "DeliverResult", idempotencyKey, in, nil)
	var httpErr *restatex.HTTPError
	if errors.As(err, &httpErr) && httpErr.Status == http.StatusServiceUnavailable {
		// Restate retains terminal errors, including 503. A cached transient
		// answer must never make recovery impossible: execute afresh, with no
		// idempotency key, after the object invocation failed without delivery.
		return c.Call(ctx, GateServiceName, "", "DeliverResult", in, nil)
	}
	return err
}

// CallGetAssignment reads a session's relay view through the gate.
func CallGetAssignment(ctx context.Context, c Caller, sid string) (RelayView, error) {
	var v RelayView
	if err := c.Call(ctx, GateServiceName, "", "GetAssignment", GateSession{SessionID: sid}, &v); err != nil {
		return RelayView{}, err
	}
	return v, nil
}

// CallStopCommand stops the command running in session sid through the gate.
func CallStopCommand(ctx context.Context, c Caller, sid string) error {
	return c.Call(ctx, GateServiceName, "", "StopCommand", GateSession{SessionID: sid}, nil)
}
