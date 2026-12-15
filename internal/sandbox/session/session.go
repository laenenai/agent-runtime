// Package session hosts the SandboxSession virtual object: the durable owner of
// one sandbox session's lifecycle.
//
// It exists so that a sandbox has exactly one authoritative state machine. A
// node may crash, a bridge may redeliver, and a caller may retry, but creating a
// VM, running a command and destroying the session each happen at most once per
// session because Restate journals the awakeable and the state transition that
// surround them.
//
// Invariants:
//   - The object key is the sandbox session ID, and it passes natsx.ValidID
//     before it can reach a NATS subject, an object-store bucket or a VM
//     directory.
//   - A handler never blocks on a node directly. It sends through a durable Run
//     step and waits on an awakeable, so a restart resumes where it stopped.
//   - Every state transition is written before the work it authorises, so a
//     replay observes the same assignment the first attempt did.
package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

// Assignment states. A session is pending while a node is being found, active
// while it has one, and destroyed once its VM is gone.
const (
	StatusPending   = "pending"
	StatusActive    = "active"
	StatusDestroyed = "destroyed"
)

// State keys. They are part of the durable journal's meaning: changing one
// orphans the sessions written before the change.
const (
	stateAssignment = "assignment"
	stateJobSeq     = "job_seq"
)

// commandRequestTimeout bounds one NATS request for a command. A node on the
// same network answers its command subscription immediately; a longer wait
// means the node is gone, not slow.
const commandRequestTimeout = 5 * time.Second

// commandAttempts is how many request attempts a command may make before the
// node is declared unavailable. With commandRequestTimeout it caps one Run
// step's work at 25 s, plus the backoff between attempts.
const commandAttempts = 5

// commandBackoffs are the delays between command attempts. A node that is
// reconnecting answers "no responders" instantly, so retrying without a delay
// would exhaust every attempt before it can come back. The last delay repeats
// if the schedule is ever shorter than the attempt count.
var commandBackoffs = []time.Duration{
	200 * time.Millisecond,
	400 * time.Millisecond,
	800 * time.Millisecond,
	1600 * time.Millisecond,
}

// claimTimeout is how long Ensure waits for a node to claim a session before
// giving up. It is a variable so a test can shorten it; production always uses
// the default. Without it a session nobody claims would block the object's lock
// forever.
var claimTimeout = 2 * time.Minute

// execGrace is how long the object waits past a command's exec timeout before
// deciding the node will never answer. The node enforces its own, shorter,
// timeout; this is the outer bound.
const execGrace = 30 * time.Second

// CancelSignal is the value a run's Cancel hands to an in-flight command. Do
// returns it as the command's error, which the run reads as "the user stopped
// this", never as a sandbox fault.
const CancelSignal = "cancelled"

// Assignment is the session's view of where it runs. PendingAwakeable is the
// awakeable the current Ensure or Do call is waiting on; the bridge checks a
// result against it, so a stale or forged result cannot complete a command.
// CancelAwakeable is the one a running command waits on for a cancellation, so
// a Cancel reaches the command itself instead of queueing behind it.
type Assignment struct {
	Tenant           string `json:"tenant"`
	NodeID           string `json:"node_id"`
	Status           string `json:"status"`
	PendingAwakeable string `json:"pending_awakeable"`
	CancelAwakeable  string `json:"cancel_awakeable,omitempty"`
}

// EnsureRequest creates a session with an image and optional staged files.
type EnsureRequest struct {
	Tenant string            `json:"tenant"`
	Image  string            `json:"image"`
	Files  []proto.StageFile `json:"files,omitempty"`
}

// Object is the SandboxSession virtual object. It is registered under the name
// "SandboxSession" and keyed by sandbox session ID.
type Object struct {
	NC *nats.Conn
	JS jetstream.JetStream
}

// ServiceName pins the registered name. A caller addresses "SandboxSession",
// not the Go type, so the name may not follow a rename of this struct.
func (o *Object) ServiceName() string { return "SandboxSession" }

// Ensure returns the session's assignment, creating the sandbox on first call.
// It is idempotent: an active session is returned as it is, so a retried Ensure
// cannot start a second VM.
func (o *Object) Ensure(ctx restate.ObjectContext, req EnsureRequest) (Assignment, error) {
	sid := restate.Key(ctx)
	if err := o.validateSession(sid, req.Tenant, req.Image); err != nil {
		return Assignment{}, err
	}

	a, err := getAssignment(ctx)
	if err != nil {
		return Assignment{}, err
	}
	if a.Status == StatusActive {
		return a, nil
	}
	if a.Tenant != "" && a.Tenant != req.Tenant {
		return Assignment{}, restate.TerminalErrorf("sandbox session %s belongs to another tenant", sid)
	}

	aw := restate.Awakeable[proto.Result](ctx)
	a = Assignment{Tenant: req.Tenant, Status: StatusPending, PendingAwakeable: aw.Id()}
	setAssignment(ctx, a)

	create := proto.CreateMsg{
		SessionID:   sid,
		Tenant:      req.Tenant,
		Image:       req.Image,
		AwakeableID: aw.Id(),
		Files:       req.Files,
	}
	if err := restate.RunVoid(ctx, func(rctx restate.RunContext) error {
		return o.publishCreate(rctx, create)
	}); err != nil {
		return Assignment{}, err
	}

	after := restate.After(ctx, claimTimeout)
	first, terr := restate.WaitFirst(ctx, aw, after)
	if terr != nil {
		return Assignment{}, terr
	}
	if _, timedOut := first.(restate.AfterFuture); timedOut {
		// No node claimed the session. Clear the assignment rather than leave
		// it pending, so a later claim's result is rejected instead of
		// completing a GiveUp that nobody is waiting for, and a retried Ensure
		// starts from scratch.
		setAssignment(ctx, Assignment{Tenant: req.Tenant})
		return Assignment{}, restate.ToTerminalError(
			errors.New("no sandbox capacity"),
			restate.WithErrorCode(503),
		)
	}

	res, terr := aw.Result()
	if terr != nil {
		return Assignment{}, terr
	}
	if !natsx.ValidID(res.NodeID) {
		return Assignment{}, restate.TerminalErrorf("sandbox assignment for %s carried no valid node", sid)
	}

	a.NodeID = res.NodeID
	a.Status = StatusActive
	a.PendingAwakeable = ""
	setAssignment(ctx, a)
	return a, nil
}

// Do runs one command and returns its result. The JobID comes from this
// object's counter, so two calls can never share a node's idempotency key.
// While a command is running it races the node's result, its own timeout and a
// cancellation from the run, so a Cancel releases the object's lock instead of
// waiting out a long exec.
func (o *Object) Do(ctx restate.ObjectContext, cmd proto.Command) (proto.Result, error) {
	sid := restate.Key(ctx)
	if !natsx.ValidID(sid) {
		return proto.Result{}, restate.TerminalErrorf("sandbox session id: %v", natsx.ErrInvalidID)
	}
	a, err := getAssignment(ctx)
	if err != nil {
		return proto.Result{}, err
	}
	if a.Status != StatusActive {
		return proto.Result{}, restate.TerminalErrorf("sandbox session %s is not active", sid)
	}

	jobID, err := o.nextJobID(ctx, sid)
	if err != nil {
		return proto.Result{}, err
	}
	cmd.JobID = jobID
	cmd.SessionID = sid

	aw := restate.Awakeable[proto.Result](ctx)
	// The cancellation is a second awakeable rather than the same one: a
	// rejected command would otherwise be indistinguishable from a result the
	// bridge could not verify, and the run has to tell "the user stopped this"
	// from "the sandbox broke".
	cancelAw := restate.Awakeable[string](ctx)
	cmd.AwakeableID = aw.Id()
	a.PendingAwakeable = aw.Id()
	a.CancelAwakeable = cancelAw.Id()
	setAssignment(ctx, a)
	defer o.clearPending(ctx)

	if err := o.send(ctx, a.NodeID, sid, cmd); err != nil {
		return proto.Result{}, err
	}

	timeout := execTimeout(cmd) + execGrace
	after := restate.After(ctx, timeout)
	first, terr := restate.WaitFirst(ctx, aw, after, cancelAw)
	if terr != nil {
		return proto.Result{}, terr
	}
	switch first.(type) {
	case restate.AwakeableFuture[string]:
		// The run cancelled this command. Its node job keeps running; the run
		// destroys the sandbox next, which is what ends it.
		return proto.Result{Error: CancelSignal}, nil
	case restate.AfterFuture:
		return proto.Result{Error: "sandbox timeout"}, nil
	}
	res, terr := aw.Result()
	if terr != nil {
		return proto.Result{}, terr
	}
	return res, nil
}

// Destroy removes the session's sandbox and marks the session destroyed. The
// destructive command is sent and awaited while the assignment is still active,
// so the bridge can verify its result; only then does the status change.
func (o *Object) Destroy(ctx restate.ObjectContext) error {
	sid := restate.Key(ctx)
	if !natsx.ValidID(sid) {
		return restate.TerminalErrorf("sandbox session id: %v", natsx.ErrInvalidID)
	}
	a, err := getAssignment(ctx)
	if err != nil {
		return err
	}
	if a.Status == StatusActive {
		jobID, err := o.nextJobID(ctx, sid)
		if err != nil {
			return err
		}
		aw := restate.Awakeable[proto.Result](ctx)
		a.PendingAwakeable = aw.Id()
		setAssignment(ctx, a)

		cmd := proto.Command{
			JobID:       jobID,
			SessionID:   sid,
			AwakeableID: aw.Id(),
			Op:          proto.OpDestroy,
		}
		if err := o.send(ctx, a.NodeID, sid, cmd); err != nil {
			return err
		}
		after := restate.After(ctx, proto.DefaultExecTimeout+execGrace)
		if first, terr := restate.WaitFirst(ctx, aw, after); terr != nil {
			return terr
		} else if _, timedOut := first.(restate.AfterFuture); !timedOut {
			if _, terr := aw.Result(); terr != nil {
				return terr
			}
		}
	}

	a.Status = StatusDestroyed
	a.PendingAwakeable = ""
	setAssignment(ctx, a)
	return nil
}

// GetAssignment is the read side the bridge uses to verify a result. It returns
// the zero assignment for a session that does not exist yet, which the bridge
// then rejects.
func (o *Object) GetAssignment(ctx restate.ObjectSharedContext) (Assignment, error) {
	if sid := restate.Key(ctx); !natsx.ValidID(sid) {
		return Assignment{}, restate.TerminalErrorf("sandbox session id: %v", natsx.ErrInvalidID)
	}
	return getAssignment(ctx)
}

// validateSession checks every value that reaches a subject, a bucket or a VM
// directory. The plan validates them again at the node; refusing here as well
// keeps a bad request from becoming a redelivery loop.
func (o *Object) validateSession(sid, tenant, image string) error {
	switch {
	case !natsx.ValidID(sid):
		return restate.TerminalErrorf("sandbox session id: %v", natsx.ErrInvalidID)
	case !natsx.ValidID(tenant):
		return restate.TerminalErrorf("tenant: %v", natsx.ErrInvalidID)
	case image != "" && !natsx.ValidID(image):
		return restate.TerminalErrorf("image: %v", natsx.ErrInvalidID)
	case o.NC == nil || o.JS == nil:
		return errors.New("sandbox session: missing NATS connection or JetStream")
	}
	return nil
}

// nextJobID increments the session's job counter and returns "<sid>-<n>". The
// counter is Restate state, so a replayed handler returns the same value.
func (o *Object) nextJobID(ctx restate.ObjectContext, sid string) (string, error) {
	n, err := restate.Get[int](ctx, stateJobSeq)
	if err != nil {
		return "", err
	}
	n++
	restate.Set(ctx, stateJobSeq, n)
	jobID := fmt.Sprintf("%s-%d", sid, n)
	if !natsx.ValidID(jobID) {
		return "", restate.TerminalErrorf("sandbox job id: %v", natsx.ErrInvalidID)
	}
	return jobID, nil
}

// send delivers a command to the assigned node, retrying an unacknowledged
// attempt a bounded number of times. It runs inside a Restate Run step, so
// "sent" is journaled and a replay does not send twice.
func (o *Object) send(ctx restate.ObjectContext, nodeID, sid string, cmd proto.Command) error {
	if !natsx.ValidID(nodeID) {
		return restate.TerminalErrorf("sandbox node id: %v", natsx.ErrInvalidID)
	}
	subj := proto.SubjCmd(nodeID, sid)
	if subj == "" {
		return restate.TerminalErrorf("sandbox command subject: %v", natsx.ErrInvalidID)
	}
	body, err := json.Marshal(cmd)
	if err != nil {
		return restate.TerminalErrorf("sandbox command: encode: %v", err)
	}

	return restate.RunVoid(ctx, func(rctx restate.RunContext) error {
		for attempt := 0; attempt < commandAttempts; attempt++ {
			if err := o.request(rctx, subj, body); err != nil {
				if attempt == commandAttempts-1 {
					break
				}
				if err := waitCommandBackoff(rctx, commandBackoff(attempt)); err != nil {
					return err
				}
				continue
			}
			return nil
		}
		// The node is not reachable. Restate must not retry this Run step: a
		// node that has been gone for five attempts will not come back inside
		// this invocation. The caller gets one opaque refusal; the node and
		// subject stay out of it.
		return restate.ToTerminalError(
			errors.New("sandbox node unavailable"),
			restate.WithErrorCode(503),
		)
	})
}

// commandBackoff is the delay before the next attempt. Attempts beyond the
// schedule reuse its last delay.
func commandBackoff(attempt int) time.Duration {
	if attempt < 0 {
		return commandBackoffs[0]
	}
	if attempt >= len(commandBackoffs) {
		return commandBackoffs[len(commandBackoffs)-1]
	}
	return commandBackoffs[attempt]
}

// waitCommandBackoff waits out one delay or returns as soon as the Run step is
// cancelled. Sleeping in the Run closure is durable: a replay returns the
// journaled outcome without sending again.
func waitCommandBackoff(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// request sends one command and accepts only an explicit acknowledgement.
func (o *Object) request(ctx context.Context, subj string, body []byte) error {
	rctx, cancel := context.WithTimeout(ctx, commandRequestTimeout)
	defer cancel()

	msg, err := o.NC.RequestWithContext(rctx, subj, body)
	if err != nil {
		return fmt.Errorf("request %s: %w", subj, err)
	}
	var ack proto.Ack
	if err := json.Unmarshal(msg.Data, &ack); err != nil {
		return fmt.Errorf("decode ack: %w", err)
	}
	if !ack.Accepted {
		return errors.New("sandbox node did not accept the command")
	}
	return nil
}

// publishCreate asks any node with capacity for a VM. The JetStream message ID
// is the session ID, so a retried publish within the stream's dedup window
// creates one session, not two.
func (o *Object) publishCreate(ctx context.Context, create proto.CreateMsg) error {
	body, err := json.Marshal(create)
	if err != nil {
		return fmt.Errorf("encode create message: %w", err)
	}
	if _, err := o.JS.Publish(ctx, proto.SubjCreate, body, jetstream.WithMsgID(create.SessionID)); err != nil {
		return fmt.Errorf("publish create message: %w", err)
	}
	return nil
}

// clearPending removes the awakeables a Do call waited on, so a later result
// cannot be verified against a finished command and a stale cancellation cannot
// end the next one.
func (o *Object) clearPending(ctx restate.ObjectContext) {
	a, err := getAssignment(ctx)
	if err != nil {
		return
	}
	a.PendingAwakeable = ""
	a.CancelAwakeable = ""
	setAssignment(ctx, a)
}

func getAssignment(ctx restate.ObjectSharedContext) (Assignment, error) {
	return restate.Get[Assignment](ctx, stateAssignment)
}

func setAssignment(ctx restate.ObjectContext, a Assignment) {
	restate.Set(ctx, stateAssignment, a)
}

// execTimeout is the command's own timeout, clamped to the protocol ceiling.
// A non-exec command has no exec deadline and uses the default, so any command
// still has an outer bound.
func execTimeout(cmd proto.Command) time.Duration {
	if cmd.Exec != nil && cmd.Exec.TimeoutSec > 0 {
		d := time.Duration(cmd.Exec.TimeoutSec) * time.Second
		if d > proto.MaxExecTimeout {
			return proto.MaxExecTimeout
		}
		return d
	}
	return proto.DefaultExecTimeout
}
