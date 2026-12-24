package session

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// How a sandbox result reaches the handler waiting on it (R3 Task 16c).
//
// The private network is not a boundary, and awakeable and invocation ids
// leak: the ingress resolves any awakeable whose id it is given. So a waiting
// handler listens on no awakeable. It waits on two named signals of its own
// invocation, "sandbox.result.<command id>" and "sandbox.cancel.<command id>",
// which no ingress path can resolve (TestNamedSignalNotResolvableFromIngress
// tries every plausible one against Restate 1.8.1). Only the object's own
// handlers resolve them, from inside Restate: DeliverResult after it verified
// a node's result against the assignment, and CancelCommand. The bridge
// reaches DeliverResult only through the signed SandboxGate/DeliverResult.
//
// Payloads are bytes (restate.WithBinary) and decoded by hand: a payload that
// does not decode is refused, never a panic in the SDK's decoder.

// The refusals DeliverResult and MarkExpired answer. They name nothing; the
// reason goes to the handler's log. A stale result (no command waiting, or an
// earlier one: a result after its command timed out, a redelivery after a
// success, a late expiry of an earlier sandbox) is 409; a result that does
// not fit the session (another node, session, status or kind) is 422.
var (
	errResultStale   = restate.ToTerminalError(errors.New("sandbox result stale"), restate.WithErrorCode(http.StatusConflict))
	errResultRefused = restate.ToTerminalError(errors.New("sandbox result refused"), restate.WithErrorCode(http.StatusUnprocessableEntity))
)

// ErrStaleResult marks a VerifyResult refusal of a result that answers no
// current command: benign, not a security event.
var ErrStaleResult = errors.New("verify: the result answers no current command")

// DeliverInput is one node result the bridge delivers, with the node its
// result subject named.
type DeliverInput struct {
	NodeID string       `json:"node_id"`
	Result proto.Result `json:"result"`
}

// InterruptInput names the command an Interrupt is for. Empty interrupts
// whatever runs (the run's own cancel path, from Restate).
type InterruptInput struct {
	CommandID string `json:"command_id,omitempty"`
}

func resultSignal(commandID string) string { return "sandbox.result." + commandID }
func cancelSignal(commandID string) string { return "sandbox.cancel." + commandID }

// newCommand draws a fresh command id (128 bits, hex, a valid ID) from
// crypto/rand in a journaled step, so a replay reuses it and nothing derived
// from the invocation id predicts it.
func newCommand(ctx restate.ObjectContext) (string, error) {
	return restate.Run(ctx, func(restate.RunContext) (string, error) {
		id := make([]byte, 16)
		if _, err := rand.Read(id); err != nil {
			return "", fmt.Errorf("session: command id: %w", err)
		}
		return hex.EncodeToString(id), nil
	}, restate.WithName("sandbox.command"))
}

// acceptedBackstopArchive is the backstop archive an expiry names, when it
// is the claim-fenced key of the session's current claim; any other key is
// ignored.
func acceptedBackstopArchive(a Assignment, r proto.Result) string {
	want := proto.BackstopArchiveKey(a.Thread, a.ClaimID)
	if want == "" || r.ArchiveKey != want {
		return ""
	}
	return want
}

// isCancellation reports whether err is Restate's cancellation of the
// invocation (a terminal error with code 409).
func isCancellation(err error) bool {
	te := restate.AsTerminalError(err)
	return te != nil && te.Code() == http.StatusConflict
}

// waitOutcome is how a wait for a node ended.
type waitOutcome int

const (
	waitResult waitOutcome = iota
	waitTimedOut
	waitCancelled
	// waitAborted: Restate cancelled the waiting invocation. The caller runs
	// its compensation and returns the cancellation.
	waitAborted
)

// commandWait is the named signals one claim or command is waited on. It is
// made once per command: a later wait (Ensure's compensation) reuses it, so
// no signal name is registered twice in one invocation.
type commandWait struct {
	result       restate.SignalFuture[[]byte]
	cancel       restate.SignalFuture[[]byte]
	listenResult bool
	listenCancel bool
}

// newWait registers the command's result signal and, when cancellable, its
// cancel signal.
func newWait(ctx restate.ObjectContext, commandID string, cancellable bool) *commandWait {
	w := &commandWait{
		result:       restate.Signal[[]byte](ctx, resultSignal(commandID), restate.WithBinary),
		listenResult: true,
	}
	if cancellable {
		w.cancel = restate.Signal[[]byte](ctx, cancelSignal(commandID), restate.WithBinary)
		w.listenCancel = true
	}
	return w
}

// await waits for the command's result, its cancellation or the timer. A
// payload that does not decode, or a rejected signal, is refused: logged, and
// that signal is no longer listened on (nothing outside Restate can resolve
// it, so only a bug gets here); the wait goes on to the timer. A Restate
// cancellation of the invocation returns waitAborted with the cancellation
// error.
func (o *Object) await(ctx restate.ObjectContext, w *commandWait, timer restate.AfterFuture) (proto.Result, waitOutcome, error) {
	for {
		futs := []restate.Future{timer}
		if w.listenResult {
			futs = append(futs, w.result)
		}
		if w.listenCancel {
			futs = append(futs, w.cancel)
		}
		first, terr := restate.WaitFirst(ctx, futs...)
		if terr != nil {
			return proto.Result{}, waitAborted, terr
		}
		var reason telemetry.SignalRefusal
		switch {
		case first == timer:
			return proto.Result{}, waitTimedOut, nil
		case w.listenCancel && first == w.cancel:
			w.listenCancel = false
			if _, terr := w.cancel.Result(); terr == nil {
				return proto.Result{}, waitCancelled, nil
			}
			reason = telemetry.SignalRejected
		default:
			w.listenResult = false
			r, why := decodeResult(w.result)
			if why == "" {
				return r, waitResult, nil
			}
			reason = why
		}
		// Only the object's own handlers resolve these signals: a refusal is
		// a bug or a breach, so it is an error and a metric to alert on.
		ctx.Log().Error("sandbox: refused a signal payload", "session", restate.Key(ctx), "reason", string(reason))
		recordSignalRefused(ctx, reason)
	}
}

// decodeResult decodes a result signal's bytes by hand. A refusal names
// its reason; a decoded result names none.
func decodeResult(f restate.SignalFuture[[]byte]) (proto.Result, telemetry.SignalRefusal) {
	raw, terr := f.Result()
	if terr != nil {
		return proto.Result{}, telemetry.SignalRejected
	}
	var r proto.Result
	if err := json.Unmarshal(raw, &r); err != nil {
		return proto.Result{}, telemetry.SignalUndecodable
	}
	return r, ""
}

// recordSignalRefused counts one refused payload once: in a journaled step,
// so a replay does not count it again.
func recordSignalRefused(ctx restate.ObjectContext, reason telemetry.SignalRefusal) {
	_ = restate.RunVoid(ctx, func(rc restate.RunContext) error {
		telemetry.Metrics().SandboxSignalRefused.Add(rc, reason)
		return nil
	}, restate.WithName("sandbox.signal_refused"))
}

// DeliverResult hands one node result to the claim or command the session is
// waiting on. It is ingress-private: the bridge reaches it only through the
// signed SandboxGate/DeliverResult. It is shared, because Ensure and Do hold
// the object's lock while they wait. It re-reads the assignment, runs
// VerifyResult against it (node, session, status, command id) and only then
// resolves the waiting invocation's result signal. A refused result changes
// nothing: 409 when stale, 422 otherwise.
func (o *Object) DeliverResult(ctx restate.ObjectSharedContext, in DeliverInput) error {
	sid := restate.Key(ctx)
	if !natsx.ValidID(sid) {
		return restate.TerminalErrorf("sandbox session id: %v", natsx.ErrInvalidID)
	}
	if in.Result.Kind == proto.ResultExpired {
		// An expiry answers no command; the gate sends it to MarkExpired.
		return errResultRefused
	}
	a, err := getAssignment(ctx)
	if err != nil {
		return err
	}
	if err := VerifyResult(in.NodeID, sid, a, in.Result); err != nil {
		return refuseResult(ctx, sid, err)
	}
	if err := restate.RunVoid(ctx, func(rctx restate.RunContext) error {
		return o.finalizeResult(rctx, a, in.Result)
	}, restate.WithName("sandbox.finalize_result"), restate.WithMaxRetryAttempts(1)); err != nil {
		if terminal := restate.AsTerminalError(err); terminal != nil && terminal.Code() == http.StatusUnprocessableEntity {
			ctx.Log().Warn("sandbox: security: refused a staged result", "session", sid)
			return errResultRefused
		}
		ctx.Log().Warn("sandbox: staged result finalization unavailable", "session", sid)
		return err
	}
	body, err := json.Marshal(in.Result)
	if err != nil {
		return restate.TerminalErrorf("sandbox result: encode: %v", err)
	}
	restate.ResolveSignal(ctx, a.Waiter, resultSignal(a.CommandID), body, restate.WithBinary)
	return nil
}

// refuseResult logs a VerifyResult refusal and answers it: stale at info, a
// mismatch as a security event.
func refuseResult(ctx restate.Context, sid string, err error) error {
	if errors.Is(err, ErrStaleResult) {
		ctx.Log().Info("sandbox: refused a stale result", "session", sid, "reason", "stale")
		return errResultStale
	}
	ctx.Log().Warn("sandbox: security: refused a sandbox result", "session", sid, "reason", err.Error())
	return errResultRefused
}

// CancelCommand cancels the command Do is running, from inside Restate: it
// resolves the waiting invocation's cancel signal, and Do returns
// CancelSignal. It is ingress-private and shared (Do holds the lock); the
// run's Cancel calls it. It answers nothing: no command id leaves the object.
func (o *Object) CancelCommand(ctx restate.ObjectSharedContext) error {
	sid := restate.Key(ctx)
	if !natsx.ValidID(sid) {
		return restate.TerminalErrorf("sandbox session id: %v", natsx.ErrInvalidID)
	}
	a, err := getAssignment(ctx)
	if err != nil {
		return err
	}
	cancelPending(ctx, a)
	return nil
}

// cancelPending resolves the cancel signal of a's current command, if any.
func cancelPending(ctx restate.ObjectSharedContext, a Assignment) string {
	if a.CommandID == "" || a.Waiter == "" {
		return ""
	}
	restate.ResolveSignal(ctx, a.Waiter, cancelSignal(a.CommandID), []byte("cancel"), restate.WithBinary)
	return a.CommandID
}

// StopCommand releases the running command and interrupts the sandbox's work
// in one step. It is ingress-private: the runtime's in-flight stopper reaches
// it only through the signed SandboxGate/StopCommand. It is shared, because
// the command's Do holds the lock: it resolves the command's cancel signal
// (Do then returns CancelSignal) and queues an Interrupt for that command
// behind Do to kill the node job. With no command running it does nothing.
func (o *Object) StopCommand(ctx restate.ObjectSharedContext) error {
	sid := restate.Key(ctx)
	if !natsx.ValidID(sid) {
		return restate.TerminalErrorf("sandbox session id: %v", natsx.ErrInvalidID)
	}
	a, err := getAssignment(ctx)
	if err != nil {
		return err
	}
	cmd := cancelPending(ctx, a)
	if cmd == "" {
		return nil
	}
	restate.ObjectSend(ctx, "SandboxSession", sid, "Interrupt").Send(InterruptInput{CommandID: cmd})
	return nil
}

// RelayView answers the bridge's frame relay, through
// SandboxGate/GetAssignment.
func (o *Object) RelayView(ctx restate.ObjectSharedContext) (RelayView, error) {
	if sid := restate.Key(ctx); !natsx.ValidID(sid) {
		return RelayView{}, restate.TerminalErrorf("sandbox session id: %v", natsx.ErrInvalidID)
	}
	a, err := getAssignment(ctx)
	if err != nil {
		return RelayView{}, err
	}
	return RelayView{TenantKey: a.TenantKey, NodeID: a.NodeID, Status: a.Status}, nil
}

// ImageView answers CurrentImage: the active sandbox's image and the status.
func (o *Object) ImageView(ctx restate.ObjectSharedContext) (ImageView, error) {
	if sid := restate.Key(ctx); !natsx.ValidID(sid) {
		return ImageView{}, restate.TerminalErrorf("sandbox session id: %v", natsx.ErrInvalidID)
	}
	a, err := getAssignment(ctx)
	if err != nil {
		return ImageView{}, err
	}
	return ImageView{Image: a.Image, Status: a.Status}, nil
}

// VerifyResult is the trust boundary for one node result, checked inside
// Restate against the assignment: the subject names the node and session,
// only a pending session may be claimed (by the node that claims it), only
// the assigned node of an active session may answer its commands, the result
// must name the command the session is waiting on, and only the node of the
// active sandbox may report a backstop expiry, naming the claim that created
// it. A refusal wraps ErrStaleResult when the result fits the session but
// answers no current command.
func VerifyResult(subjNode, subjSID string, a Assignment, r proto.Result) error {
	switch {
	case !natsx.ValidID(subjNode):
		return fmt.Errorf("verify: node id: %w", natsx.ErrInvalidID)
	case !natsx.ValidID(subjSID):
		return fmt.Errorf("verify: session id: %w", natsx.ErrInvalidID)
	case r.SessionID != subjSID:
		return errors.New("verify: result session does not match its subject")
	}

	switch r.Kind {
	case proto.ResultExpired:
		// A backstop expiry answers no command: it is a lifecycle notice from
		// the node that held the sandbox.
		switch {
		case a.Status != StatusActive:
			return fmt.Errorf("verify: session is not active: %w", ErrStaleResult)
		case a.NodeID != subjNode:
			return errors.New("verify: node is not the session's assigned node")
		case a.ClaimID == "" || r.CommandID != a.ClaimID:
			return fmt.Errorf("verify: expiry of an earlier sandbox: %w", ErrStaleResult)
		}
		return nil
	case proto.ResultAssigned:
		if r.NodeID != subjNode {
			return errors.New("verify: assignment names a different node")
		}
	case proto.ResultCommand:
		if a.Status == StatusActive && a.NodeID != subjNode {
			return errors.New("verify: node is not the session's assigned node")
		}
	default:
		return errors.New("verify: unknown result kind")
	}

	if a.CommandID == "" || a.Waiter == "" || r.CommandID != a.CommandID {
		return fmt.Errorf("verify: no command waiting on this result: %w", ErrStaleResult)
	}
	switch r.Kind {
	case proto.ResultAssigned:
		if a.Status != StatusPending {
			return errors.New("verify: session is not waiting for an assignment")
		}
	case proto.ResultCommand:
		if a.Status != StatusActive || a.NodeID != subjNode {
			return errors.New("verify: session is not active on this node")
		}
	}
	return nil
}
