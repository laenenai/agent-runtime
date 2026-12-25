// Package session hosts the SandboxSession virtual object: the durable owner of
// one sandbox session's lifecycle.
//
// A sandbox belongs to a thread. Its object key is derived from the tenant and
// the thread (SandboxID), so two tenants can never share one, and it survives
// across the runs of a thread. It exists so that a sandbox has exactly one
// authoritative state machine: a node may crash, a bridge may redeliver, and a
// caller may retry, but creating a VM, running a command, archiving the
// workspace and destroying the session each happen at most once per generation
// because Restate journals the awakeable and the state transition that surround
// them.
//
// Invariants:
//   - The object key is the sandbox ID, and it passes natsx.ValidID before it
//     can reach a NATS subject, an object-store bucket or a VM directory.
//   - A handler never blocks on a node directly. It sends through a durable Run
//     step and waits on an awakeable, so a restart resumes where it stopped.
//   - Every state transition is written before the work it authorises, so a
//     replay observes the same assignment the first attempt did.
//   - A sandbox never outlives its idle timeout or maximum lifetime: every
//     Ensure and Do supersedes the previous idle timer with a new generation,
//     and the creation timer forces the maximum lifetime.
package session

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/keyring"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// Assignment states. A session is pending while a node is being found, active
// while it has one, expired once its idle or maximum lifetime ended, and
// destroyed once its VM is gone for good.
const (
	StatusPending   = "pending"
	StatusActive    = "active"
	StatusExpired   = "expired"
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

// archiveTimeout bounds one archive command. A 500 MiB workspace over a slow
// link can take a while, but not forever; a node that cannot answer is gone.
const archiveTimeout = 10 * time.Minute

// CancelSignal is the value a run's Cancel hands to an in-flight command. Do
// returns it as the command's error, which the run reads as "the user stopped
// this", never as a sandbox fault.
const CancelSignal = "cancelled"

// idleTimeout is the platform's default idle timeout: a sandbox with no
// activity for this long is archived and destroyed. maxLifetime is the hard
// ceiling from creation, which no requester may raise. cmd/runtime sets both
// from SANDBOX_IDLE_TIMEOUT and SANDBOX_MAX_LIFETIME.
var (
	idleTimeout = 15 * time.Minute
	maxLifetime = 8 * time.Hour
)

// SetLifecycle sets the platform defaults for newly created sandboxes. A
// non-positive value leaves the corresponding default unchanged.
func SetLifecycle(idle, maximum time.Duration) {
	if idle > 0 {
		idleTimeout = idle
	}
	if maximum > 0 {
		maxLifetime = maximum
	}
}

// Lifecycle returns the current platform defaults, so a caller can restore them
// after a test overrides them.
func Lifecycle() (idle, maximum time.Duration) { return idleTimeout, maxLifetime }

// Assignment is the session's state. It never leaves Restate as it is: every
// handler answers a view without the fields marked internal.
//
// CommandID is the opaque, random id of the claim or command the session is
// waiting on; the node receives it and echoes it in its result, and
// DeliverResult refuses a result that names another. Waiter is the invocation
// waiting on it (Ensure, Do or one of their operations): DeliverResult and
// CancelCommand resolve that invocation's named signals, "sandbox.result.<id>"
// and "sandbox.cancel.<id>", from inside Restate. No ingress path reaches a
// named signal (TestNamedSignalNotResolvableFromIngress). ClaimID is the
// claim that created the active sandbox, so a backstop expiry from an earlier
// sandbox of the session is refused. LastCommand is the most recent command
// Do started, so a queued Interrupt for an earlier one does nothing.
//
// Gen is the activity generation: each Ensure and Do bumps it and schedules an
// Expire for that generation, so a superseded timer does nothing. CreatedAt
// starts the maximum-lifetime clock. Restored records that this sandbox was
// created from the thread's workspace archive; Ensure returns it once, and the
// run prefixes its first tool result with the restore notice. Image is the
// image the active sandbox was created with, so Ensure can refuse to keep
// serving an assignment the caller did not ask for.
type Assignment struct {
	TenantKey   tenancy.Key   `json:"tenant_key,omitzero"`
	Thread      string        `json:"thread,omitempty"`
	Image       string        `json:"image,omitempty"`
	NodeID      string        `json:"node_id"`
	Status      string        `json:"status"`
	Gen         int           `json:"gen,omitempty"`
	CreatedAt   time.Time     `json:"created_at,omitzero"`
	IdleTimeout time.Duration `json:"idle_timeout,omitempty"`
	MaxLifetime time.Duration `json:"max_lifetime,omitempty"`
	Restored    bool          `json:"restored,omitempty"`

	// Internal: never in a handler's output.
	CommandID   string `json:"command_id,omitempty"`
	Waiter      string `json:"waiter,omitempty"`
	ClaimID     string `json:"claim_id,omitempty"`
	LastCommand string `json:"last_command,omitempty"`
	// BackstopArchive is the claim-fenced archive sandboxd's backstop wrote
	// for the current claim, recorded by MarkExpired; the next Ensure
	// restores it before the thread's workspace archive.
	BackstopArchive string `json:"backstop_archive,omitempty"`
}

// AssignmentView is the assignment as Ensure and the private GetAssignment
// answer it: no command id, waiting invocation or claim id. Busy says a claim
// or command is in flight.
type AssignmentView struct {
	TenantKey   tenancy.Key   `json:"tenant_key,omitzero"`
	Thread      string        `json:"thread,omitempty"`
	Image       string        `json:"image,omitempty"`
	NodeID      string        `json:"node_id"`
	Status      string        `json:"status"`
	Gen         int           `json:"gen,omitempty"`
	CreatedAt   time.Time     `json:"created_at,omitzero"`
	IdleTimeout time.Duration `json:"idle_timeout,omitempty"`
	MaxLifetime time.Duration `json:"max_lifetime,omitempty"`
	Restored    bool          `json:"restored,omitempty"`
	Busy        bool          `json:"busy,omitempty"`
}

// View is a without its internal fields.
func (a Assignment) View() AssignmentView {
	return AssignmentView{
		TenantKey:   a.TenantKey,
		Thread:      a.Thread,
		Image:       a.Image,
		NodeID:      a.NodeID,
		Status:      a.Status,
		Gen:         a.Gen,
		CreatedAt:   a.CreatedAt,
		IdleTimeout: a.IdleTimeout,
		MaxLifetime: a.MaxLifetime,
		Restored:    a.Restored,
		Busy:        a.CommandID != "",
	}
}

// RelayView is what the bridge's frame relay needs, through
// SandboxGate/GetAssignment: the node a frame must come from, whether the
// sandbox is active, and the tenant the event belongs to.
type RelayView struct {
	TenantKey tenancy.Key `json:"tenant_key,omitzero"`
	NodeID    string      `json:"node_id"`
	Status    string      `json:"status"`
}

// ImageView is what CurrentImage needs.
type ImageView struct {
	Image  string `json:"image,omitempty"`
	Status string `json:"status"`
}

// clearCommand forgets the claim or command a has been waiting on, so a later
// result cannot be delivered to a finished command and a stale cancellation
// cannot end the next one.
func (a *Assignment) clearCommand() {
	a.CommandID = ""
	a.Waiter = ""
}

// EnsureRequest creates a session with an image and optional staged files.
// TenantKey names the tenant's workspace bucket and KEK; the raw tenant id
// never reaches the sandbox. Thread names the archive prefix. IdleTimeout and
// MaxLifetime are the effective limits; a zero value means the platform
// default.
type EnsureRequest struct {
	TenantKey   tenancy.Key       `json:"tenant_key"`
	Thread      string            `json:"thread"`
	Image       string            `json:"image"`
	AppName     telemetry.AppName `json:"app_name,omitempty"`
	IdleTimeout time.Duration     `json:"idle_timeout,omitempty"`
	MaxLifetime time.Duration     `json:"max_lifetime,omitempty"`
	ExpiresAt   time.Time         `json:"expires_at,omitempty"`
	Files       []proto.StageFile `json:"files,omitempty"`
}

// ExpireInput is one scheduled expiry. Force comes from the maximum-lifetime
// timer and ignores Gen; otherwise only the timer matching the current
// generation may expire the sandbox.
type ExpireInput struct {
	Gen   int  `json:"gen"`
	Force bool `json:"force,omitempty"`
}

// ArchiveResult reports what one archive command did. TooLarge means the
// workspace exceeded the platform's archive limit and was not saved.
type ArchiveResult struct {
	Key      string `json:"key,omitempty"`
	TooLarge bool   `json:"too_large,omitempty"`
}

// Object is the SandboxSession virtual object. It is registered under the name
// "SandboxSession" and keyed by sandbox ID.
type Object struct {
	NC *nats.Conn
	JS jetstream.JetStream
	// Keys is the tenant key manager the core uses to unwrap thread DEKs.
	// The node that runs the sandbox never sees it; the DEK it needs travels
	// in the CreateMsg and in workspace commands.
	Keys keyring.KeyManager
	// Fence, when set, is read before each queued command of a run: a run the
	// stuck-run sweep abandoned gets no further command executed. Nil runs
	// every command (tests, and deployments without run records).
	Fence RunFence

	// afterSend, when set, replaces the error Do's publish of cmd returned.
	// Only the test binary sets it (export_test.go), to stand in for a
	// Restate cancellation that lands around the publish; production never
	// does, and it is per object, not package state.
	afterSend func(cmd proto.Command, err error) error
}

// RunFence reports whether a run was abandoned from outside (its record's
// abandoned mark). runrecord.Store implements it.
type RunFence interface {
	Abandoned(ctx context.Context, tk tenancy.Key, run string) (bool, error)
}

// fenceTimeout bounds the fence read before a command.
const fenceTimeout = 2 * time.Second

// ServiceName pins the registered name. A caller addresses "SandboxSession",
// not the Go type, so the name may not follow a rename of this struct.
func (o *Object) ServiceName() string { return "SandboxSession" }

// SandboxID derives the sandbox object key from a tenant key and a thread: the
// first 32 hex characters of sha256(key + "/" + thread). It is stable across
// runs of the thread, fits natsx.ValidID, and cannot collide across tenants or
// issuers without breaking SHA-256. A zero or invalid tenant key, or an
// invalid thread, yields "".
func SandboxID(k tenancy.Key, thread string) string {
	if k.IsZero() || !natsx.ValidID(k.String()) || !natsx.ValidID(thread) {
		return ""
	}
	sum := sha256.Sum256([]byte(k.String() + "/" + thread))
	return hex.EncodeToString(sum[:])[:32]
}

// workspaceArchiveKey is where a thread's workspace archive lives in the
// tenant's workspace bucket.
func workspaceArchiveKey(thread string) string {
	return "threads/" + thread + "/workspace.tar.gz"
}

// Ensure returns the session's assignment, creating the sandbox on first call
// and restoring the thread's archive when one exists. It is idempotent: an
// active session for the same image is returned as it is, so a retried Ensure
// cannot start a second VM. When the request names another image, the active
// sandbox's workspace is archived, the sandbox destroyed and a new one created
// with the requested image; the archive is restored through the normal path.
func (o *Object) Ensure(ctx restate.ObjectContext, req EnsureRequest) (AssignmentView, error) {
	a, err := o.ensure(ctx, req)
	if err != nil {
		return AssignmentView{}, err
	}
	return a.View(), nil
}

func (o *Object) ensure(ctx restate.ObjectContext, req EnsureRequest) (Assignment, error) {
	sid := restate.Key(ctx)
	if err := o.validateSession(sid, req); err != nil {
		return Assignment{}, err
	}

	a, err := getAssignment(ctx)
	if err != nil {
		return Assignment{}, err
	}
	if !a.TenantKey.IsZero() && a.TenantKey != req.TenantKey {
		return Assignment{}, restate.TerminalErrorf("sandbox session %s belongs to another tenant", sid)
	}
	if a.Status == StatusActive {
		if a.Image == req.Image {
			return o.touch(ctx, a)
		}
		// The thread's sandbox runs another image. Archive before destroying:
		// the workspace is the only thing that survives the switch, and the
		// create below restores it into the new image.
		res, err := o.archive(ctx, sid, a)
		if err != nil {
			return Assignment{}, err
		}
		if res.TooLarge {
			// Destroying now would lose the files: refuse the switch and keep
			// the sandbox the thread has.
			return Assignment{}, restate.TerminalErrorf(
				"the workspace is too large to move to sandbox image %q; remove files first", req.Image)
		}
		if err := o.destroyActive(ctx, sid, a); err != nil {
			return Assignment{}, err
		}
		a.Status = StatusExpired
		a.Restored = false
		a.clearCommand()
		setAssignment(ctx, a)
	}

	idle := req.IdleTimeout
	if idle <= 0 {
		idle = idleTimeout
	}
	maximum := req.MaxLifetime
	if maximum <= 0 {
		maximum = maxLifetime
	}

	files := req.Files
	restoredKey, err := o.restoreArchive(ctx, req.TenantKey, req.Thread, a.BackstopArchive, &files)
	restored := restoredKey != ""
	if err != nil {
		return Assignment{}, err
	}
	createdAt, err := journaledNow(ctx)
	if err != nil {
		return Assignment{}, err
	}

	// A recreated sandbox continues the previous generation, so an Expire
	// timer armed for an earlier sandbox of this session never matches it.
	prevGen := a.Gen
	claim, err := newCommand(ctx)
	if err != nil {
		return Assignment{}, err
	}
	a = Assignment{
		TenantKey:   req.TenantKey,
		Thread:      req.Thread,
		Image:       req.Image,
		Status:      StatusPending,
		Gen:         prevGen + 1,
		CreatedAt:   createdAt,
		IdleTimeout: idle,
		MaxLifetime: maximum,
		Restored:    restored,
		CommandID:   claim,
		Waiter:      ctx.Request().ID,
		// Kept until a sandbox is active again, so an Ensure that fails
		// before then does not lose the newer backstop archive.
		BackstopArchive: a.BackstopArchive,
	}
	setAssignment(ctx, a)
	wait := newWait(ctx, claim, false)

	expiresAt := req.ExpiresAt
	if expiresAt.IsZero() {
		expiresAt = createdAt.Add(maximum)
	}
	create := proto.CreateMsg{
		SessionID:   sid,
		TenantKey:   req.TenantKey,
		Thread:      req.Thread,
		Image:       req.Image,
		AppName:     req.AppName,
		V:           proto.ProtocolVersion,
		CommandID:   claim,
		IdleTimeout: idle,
		MaxLifetime: maximum,
		ExpiresAt:   expiresAt,
		Files:       files,
	}
	if err := restate.RunVoid(ctx, func(rctx restate.RunContext) error {
		return o.publishCreate(rctx, create)
	}); err != nil {
		if isCancellation(err) {
			// Restate cancelled Ensure around the publish: the create may be
			// out, so compensate as for a cancellation during the wait.
			return Assignment{}, o.abandonClaim(ctx, sid, a, wait, err)
		}
		if endErr := o.endStagingClaim(ctx, a); endErr != nil {
			return Assignment{}, errors.Join(err, endErr)
		}
		setAssignment(ctx, Assignment{TenantKey: req.TenantKey, Thread: req.Thread, Gen: a.Gen, BackstopArchive: a.BackstopArchive})
		return Assignment{}, err
	}

	res, outcome, err := o.await(ctx, wait, restate.After(ctx, claimTimeout))
	if outcome == waitAborted {
		return Assignment{}, o.abandonClaim(ctx, sid, a, wait, err)
	}
	if err != nil {
		return Assignment{}, err
	}
	if outcome == waitTimedOut {
		// No node claimed the session. Clear the assignment rather than leave
		// it pending, so a later claim's result is rejected instead of
		// completing a GiveUp that nobody is waiting for, and a retried Ensure
		// starts from scratch.
		if err := o.endStagingClaim(ctx, a); err != nil {
			return Assignment{}, err
		}
		setAssignment(ctx, Assignment{TenantKey: req.TenantKey, Thread: req.Thread, Gen: a.Gen, BackstopArchive: a.BackstopArchive})
		return Assignment{}, restate.ToTerminalError(
			errors.New("no sandbox capacity"),
			restate.WithErrorCode(503),
		)
	}

	if !natsx.ValidID(res.NodeID) {
		return Assignment{}, restate.TerminalErrorf("sandbox assignment for %s carried no valid node", sid)
	}

	if err := o.bindStagingClaim(ctx, a.TenantKey, a.Thread, claim, res.NodeID); err != nil {
		return Assignment{}, err
	}
	a.NodeID = res.NodeID
	a.Status = StatusActive
	a.ClaimID = claim
	a.BackstopArchive = ""
	a.clearCommand()
	setAssignment(ctx, a)
	if restoredKey != "" && restoredKey != workspaceArchiveKey(req.Thread) {
		o.dropBackstopArchive(ctx, req.TenantKey, req.Thread, restoredKey)
	}
	// The idle timer is superseded by every later Ensure and Do; the maximum
	// lifetime timer is not, because nothing may extend it.
	o.scheduleExpire(ctx, sid, ExpireInput{Gen: a.Gen}, a.IdleTimeout)
	o.scheduleExpire(ctx, sid, ExpireInput{Force: true}, a.MaxLifetime)
	return o.consumeRestored(ctx, a)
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

	if o.Fence != nil && cmd.RunID != "" && !a.TenantKey.IsZero() {
		// A command that waited in the object's queue is not run for a run
		// abandoned meanwhile. A failed read fails the step, and Restate
		// retries it.
		abandoned, err := restate.Run(ctx, func(rc restate.RunContext) (bool, error) {
			cctx, cancel := context.WithTimeout(rc, fenceTimeout)
			defer cancel()
			return o.Fence.Abandoned(cctx, a.TenantKey, cmd.RunID)
		})
		if err != nil {
			return proto.Result{}, fmt.Errorf("session: read the run's abandoned mark: %w", err)
		}
		if abandoned {
			return proto.Result{}, restate.TerminalErrorf("sandbox command refused: the run was abandoned")
		}
	}
	jobID, err := o.nextJobID(ctx, sid)
	if err != nil {
		return proto.Result{}, err
	}
	cmd.JobID = jobID
	cmd.SessionID = sid
	cmd.Thread = a.Thread

	command, err := newCommand(ctx)
	if err != nil {
		return proto.Result{}, err
	}
	cmd.CommandID = command
	cmd.V = proto.ProtocolVersion
	a.CommandID = command
	a.Waiter = ctx.Request().ID
	a.LastCommand = command
	setAssignment(ctx, a)
	defer o.clearPending(ctx)
	// The cancellation is a second signal rather than the result one: the
	// run has to tell "the user stopped this" from "the sandbox broke". Both
	// are registered before the command can be answered.
	wait := newWait(ctx, command, true)

	err = o.send(ctx, a, sid, cmd)
	if o.afterSend != nil {
		err = o.afterSend(cmd, err)
	}
	if err != nil {
		if isCancellation(err) {
			// Restate cancelled Do around the publish: the node may have
			// accepted the command, so its job is interrupted as for a
			// cancellation during the wait.
			o.interruptNode(ctx, sid, a)
		}
		return proto.Result{}, err
	}

	timeout := execTimeout(cmd) + execGrace
	res, outcome, err := o.await(ctx, wait, restate.After(ctx, timeout))
	if outcome == waitAborted {
		// Restate cancelled this invocation. Leave a clean session: the
		// deferred clearPending forgets the command, and the node's job is
		// interrupted so nothing keeps running for a command nobody waits on.
		o.interruptNode(ctx, sid, a)
		return proto.Result{}, err
	}
	if err != nil {
		return proto.Result{}, err
	}
	switch outcome {
	case waitCancelled:
		// The run cancelled this command. Its node job is interrupted by the
		// run's OpInterrupt next; the sandbox and its files stay.
		return o.touchResult(ctx, a, proto.Result{Error: CancelSignal})
	case waitTimedOut:
		return o.touchResult(ctx, a, proto.Result{Error: "sandbox timeout"})
	}
	return o.touchResult(ctx, a, res)
}

// Archive copies the session's workspace to the thread's archive key. It is a
// no-op for a session that is not active; a run calls it at the end of every
// turn and Expire calls it before destroying.
func (o *Object) Archive(ctx restate.ObjectContext) (ArchiveResult, error) {
	sid := restate.Key(ctx)
	if !natsx.ValidID(sid) {
		return ArchiveResult{}, restate.TerminalErrorf("sandbox session id: %v", natsx.ErrInvalidID)
	}
	a, err := getAssignment(ctx)
	if err != nil {
		return ArchiveResult{}, err
	}
	if a.Status != StatusActive {
		return ArchiveResult{}, nil
	}
	return o.archive(ctx, sid, a)
}

// Interrupt stops the sandbox's running work without destroying its files or
// its sandbox: bash process groups are killed and the Python kernel restarts.
// The cancel path uses it instead of Destroy. It is ingress-private: the run
// calls it with no command id, and StopCommand queues it with the id of the
// command it cancelled; that one does nothing once a later command started.
func (o *Object) Interrupt(ctx restate.ObjectContext, in InterruptInput) error {
	sid := restate.Key(ctx)
	if !natsx.ValidID(sid) {
		return restate.TerminalErrorf("sandbox session id: %v", natsx.ErrInvalidID)
	}
	a, err := getAssignment(ctx)
	if err != nil {
		return err
	}
	if a.Status != StatusActive {
		return nil
	}
	if in.CommandID != "" && in.CommandID != a.LastCommand {
		// A later command started since the one this Interrupt was queued
		// for: interrupting now could reach that one instead.
		return nil
	}
	if _, err := o.runOp(ctx, sid, a, proto.OpInterrupt, proto.DefaultExecTimeout); err != nil {
		return err
	}
	if _, err := o.touch(ctx, a); err != nil {
		return err
	}
	return nil
}

// SetIdleTimeout changes the session's idle timeout and supersedes the timer
// set for the previous generation. A requester or an activated skill uses it;
// the maximum lifetime is untouched.
func (o *Object) SetIdleTimeout(ctx restate.ObjectContext, d time.Duration) error {
	sid := restate.Key(ctx)
	if !natsx.ValidID(sid) {
		return restate.TerminalErrorf("sandbox session id: %v", natsx.ErrInvalidID)
	}
	if d <= 0 {
		return restate.TerminalErrorf("sandbox idle timeout must be positive")
	}
	a, err := getAssignment(ctx)
	if err != nil {
		return err
	}
	if a.Status != StatusActive {
		a.IdleTimeout = d
		setAssignment(ctx, a)
		return nil
	}
	// A new generation is required: the previous idle timer must not fire
	// early with the old delay after this change.
	a.Gen++
	a.IdleTimeout = d
	setAssignment(ctx, a)
	o.scheduleExpire(ctx, sid, ExpireInput{Gen: a.Gen}, d)
	return nil
}

// Expire archives and destroys a sandbox whose idle or maximum lifetime has
// passed. A stale timer (its generation was superseded by later activity) does
// nothing. The result is StatusExpired, so the next Ensure restores the archive
// into a fresh sandbox.
func (o *Object) Expire(ctx restate.ObjectContext, in ExpireInput) error {
	sid := restate.Key(ctx)
	if !natsx.ValidID(sid) {
		return restate.TerminalErrorf("sandbox session id: %v", natsx.ErrInvalidID)
	}
	a, err := getAssignment(ctx)
	if err != nil {
		return err
	}
	if a.Status != StatusActive {
		return nil
	}
	if !in.Force && in.Gen != a.Gen {
		return nil
	}
	if _, err := o.archive(ctx, sid, a); err != nil {
		return err
	}
	if err := o.destroyActive(ctx, sid, a); err != nil {
		return err
	}
	a.Status = StatusExpired
	a.Restored = false
	a.clearCommand()
	setAssignment(ctx, a)
	return o.endStagingClaim(ctx, a)
}

// MarkExpired records that sandboxd's backstop archived and destroyed the
// sandbox. It is ingress-private: the bridge reaches it only through the
// signed SandboxGate/DeliverResult, with the node its result subject named.
// The expiry is verified here, against the assignment this handler holds the
// lock on: only the node the active sandbox runs on may report one. The next
// Ensure restores the archive.
func (o *Object) MarkExpired(ctx restate.ObjectContext, in DeliverInput) error {
	sid := restate.Key(ctx)
	if !natsx.ValidID(sid) {
		return restate.TerminalErrorf("sandbox session id: %v", natsx.ErrInvalidID)
	}
	a, err := getAssignment(ctx)
	if err != nil {
		return err
	}
	if in.Result.Kind != proto.ResultExpired {
		return errResultRefused
	}
	if err := VerifyResult(in.NodeID, sid, a, in.Result); err != nil {
		return refuseResult(ctx, sid, err)
	}
	if err := restate.RunVoid(ctx, func(rctx restate.RunContext) error {
		if err := o.finalizeResult(rctx, a, in.Result); err != nil {
			return err
		}
		if in.Result.Staged != nil {
			// The node holds the sandbox's VM alive until this
			// confirmation: the archive the expiry staged is now durably
			// finalized, so the VM — the only other copy — may go.
			return confirmBackstopArchive(o.NC, in.NodeID, sid, in.Result)
		}
		return nil
	}, restate.WithName("sandbox.finalize_expiry"), restate.WithMaxRetryAttempts(1)); err != nil {
		if terminal := restate.AsTerminalError(err); terminal != nil && terminal.Code() == http.StatusUnprocessableEntity {
			ctx.Log().Warn("sandbox: security: refused a staged expiry", "session", sid)
			return errResultRefused
		}
		ctx.Log().Warn("sandbox: staged expiry finalization unavailable", "session", sid)
		return err
	}
	a.BackstopArchive = acceptedBackstopArchive(a, in.Result)
	a.Status = StatusExpired
	a.Restored = false
	a.clearCommand()
	setAssignment(ctx, a)
	return o.endStagingClaim(ctx, a)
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
		if err := o.destroyActive(ctx, sid, a); err != nil {
			return err
		}
	}

	a.Status = StatusDestroyed
	a.clearCommand()
	setAssignment(ctx, a)
	return o.endStagingClaim(ctx, a)
}

// GetAssignment reads the session's assignment without its internal fields.
// It is ingress-private; tests and operators read it from Restate.
func (o *Object) GetAssignment(ctx restate.ObjectSharedContext) (AssignmentView, error) {
	if sid := restate.Key(ctx); !natsx.ValidID(sid) {
		return AssignmentView{}, restate.TerminalErrorf("sandbox session id: %v", natsx.ErrInvalidID)
	}
	a, err := getAssignment(ctx)
	if err != nil {
		return AssignmentView{}, err
	}
	return a.View(), nil
}

// touch records activity: it bumps the generation, writes it, and schedules the
// matching idle expiry, which supersedes every earlier idle timer.
func (o *Object) touch(ctx restate.ObjectContext, a Assignment) (Assignment, error) {
	sid := restate.Key(ctx)
	a.Gen++
	setAssignment(ctx, a)
	o.scheduleExpire(ctx, sid, ExpireInput{Gen: a.Gen}, o.idleFor(a))
	return o.consumeRestored(ctx, a)
}

// touchResult is touch for a command that has produced its result. The result
// is returned even when the touch cannot be recorded, because losing the
// command's output would be worse than a slightly early expiry.
func (o *Object) touchResult(ctx restate.ObjectContext, a Assignment, res proto.Result) (proto.Result, error) {
	if _, err := o.touch(ctx, a); err != nil {
		return proto.Result{}, err
	}
	// The command id stays in the object: the run's journal never holds one.
	res.CommandID = ""
	return res, nil
}

// consumeRestored clears the one-shot restore flag from state before returning
// it, so only the first Ensure of a restored sandbox tells the run its files
// came back.
func (o *Object) consumeRestored(ctx restate.ObjectContext, a Assignment) (Assignment, error) {
	out := a
	if a.Restored {
		a.Restored = false
		setAssignment(ctx, a)
	}
	return out, nil
}

// idleFor is the idle timeout a touch should schedule.
func (o *Object) idleFor(a Assignment) time.Duration {
	if a.IdleTimeout > 0 {
		return a.IdleTimeout
	}
	return idleTimeout
}

// scheduleExpire queues one delayed Expire on this object.
func (o *Object) scheduleExpire(ctx restate.ObjectContext, sid string, in ExpireInput, d time.Duration) {
	if d <= 0 {
		return
	}
	restate.ObjectSend(ctx, "SandboxSession", sid, "Expire").Send(in, restate.WithDelay(d))
}

// restoreArchive checks for the thread's archive and, when it exists, prepends
// a StageFile that asks the node to unpack it before any uploaded file.
func (o *Object) restoreArchive(ctx restate.ObjectContext, tenantKey tenancy.Key, thread, backstop string, files *[]proto.StageFile) (string, error) {
	if thread == "" {
		return "", nil
	}
	// The current claim's backstop archive, when MarkExpired recorded one,
	// is newer than the thread's workspace archive.
	candidates := []string{workspaceArchiveKey(thread)}
	if backstop != "" {
		candidates = append([]string{backstop}, candidates...)
	}
	key, err := restate.Run(ctx, func(rctx restate.RunContext) (string, error) {
		store, err := natsx.WorkspaceBucket(rctx, o.JS, tenantKey, o.Keys)
		if err != nil {
			return "", err
		}
		for _, k := range candidates {
			_, err = store.Stat(rctx, tenantKey, thread, k)
			if errors.Is(err, jetstream.ErrObjectNotFound) {
				continue
			}
			if err != nil {
				return "", err
			}
			return k, nil
		}
		return "", nil
	})
	if err != nil || key == "" {
		return "", err
	}
	restored := make([]proto.StageFile, 0, len(*files)+1)
	restored = append(restored, proto.StageFile{ObjectKey: key, Unpack: true})
	*files = append(restored, *files...)
	return key, nil
}

// dropBackstopArchive deletes a claim-fenced backstop archive once a new
// sandbox restored it: from then on the sandbox, and its own archives to the
// thread's workspace archive, hold that state. A failed delete is only
// logged; the object is then left in the bucket. (A backstop archive no
// Ensure ever restores is cleaned up elsewhere, not here.)
func (o *Object) dropBackstopArchive(ctx restate.ObjectContext, tenantKey tenancy.Key, thread, key string) {
	err := restate.RunVoid(ctx, func(rctx restate.RunContext) error {
		store, err := natsx.WorkspaceBucket(rctx, o.JS, tenantKey, o.Keys)
		if err != nil {
			return err
		}
		if err := store.Delete(rctx, tenantKey, thread, key); err != nil && !errors.Is(err, jetstream.ErrObjectNotFound) {
			return restate.ToTerminalError(err)
		}
		return nil
	}, restate.WithName("sandbox.drop_backstop_archive"))
	if err != nil {
		ctx.Log().Warn("sandbox: delete a restored backstop archive", "session", restate.Key(ctx))
	}
}

// archive sends OpArchive and waits for its result. A workspace over the
// platform limit is reported rather than retried.
func (o *Object) archive(ctx restate.ObjectContext, sid string, a Assignment) (ArchiveResult, error) {
	res, err := o.runOp(ctx, sid, a, proto.OpArchive, archiveTimeout)
	if err != nil {
		return ArchiveResult{}, err
	}
	if res.ArchiveTooLarge {
		return ArchiveResult{TooLarge: true}, nil
	}
	if res.Error != "" {
		return ArchiveResult{}, restate.ToTerminalError(errors.New(res.Error))
	}
	return ArchiveResult{Key: res.ArchiveKey}, nil
}

// destroyActive sends OpDestroy and waits for its result.
func (o *Object) destroyActive(ctx restate.ObjectContext, sid string, a Assignment) error {
	if _, err := o.runOp(ctx, sid, a, proto.OpDestroy, proto.DefaultExecTimeout); err != nil {
		return err
	}
	return o.endStagingClaim(ctx, a)
}

// runOp sends one non-exec operation and waits for the node's result.
func (o *Object) runOp(ctx restate.ObjectContext, sid string, a Assignment, op proto.Op, timeout time.Duration) (proto.Result, error) {
	jobID, err := o.nextJobID(ctx, sid)
	if err != nil {
		return proto.Result{}, err
	}
	command, err := newCommand(ctx)
	if err != nil {
		return proto.Result{}, err
	}
	a.CommandID = command
	a.Waiter = ctx.Request().ID
	setAssignment(ctx, a)
	defer o.clearPending(ctx)
	wait := newWait(ctx, command, false)

	cmd := proto.Command{
		V:         proto.ProtocolVersion,
		JobID:     jobID,
		SessionID: sid,
		Thread:    a.Thread,
		CommandID: command,
		Op:        op,
	}
	if err := o.send(ctx, a, sid, cmd); err != nil {
		return proto.Result{}, err
	}
	// A Restate cancellation (waitAborted) returns its error; the deferred
	// clearPending forgets the command.
	res, outcome, err := o.await(ctx, wait, restate.After(ctx, timeout+execGrace))
	if err != nil {
		return proto.Result{}, err
	}
	if outcome == waitTimedOut {
		return proto.Result{Error: "sandbox timeout"}, nil
	}
	return res, nil
}

// validateSession checks every value that reaches a subject, a bucket or a VM
// directory. The plan validates them again at the node; refusing here as well
// keeps a bad request from becoming a redelivery loop.
func (o *Object) validateSession(sid string, req EnsureRequest) error {
	switch {
	case !natsx.ValidID(sid):
		return restate.TerminalErrorf("sandbox session id: %v", natsx.ErrInvalidID)
	case req.TenantKey.IsZero():
		return restate.TerminalErrorf("tenant key: %v", tenancy.ErrInvalidKey)
	case !natsx.ValidID(req.Thread):
		return restate.TerminalErrorf("thread id: %v", natsx.ErrInvalidID)
	case req.Image != "" && !natsx.ValidID(req.Image):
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
//
// The thread's workspace key is attached inside that step, for the commands
// that may move files: the key is derived and used within one journaled step
// and never becomes a Restate state value.
func (o *Object) send(ctx restate.ObjectContext, a Assignment, sid string, cmd proto.Command) error {
	if !natsx.ValidID(a.NodeID) {
		return restate.TerminalErrorf("sandbox node id: %v", natsx.ErrInvalidID)
	}
	subj := proto.SubjCmd(a.NodeID, sid)
	if subj == "" {
		return restate.TerminalErrorf("sandbox command subject: %v", natsx.ErrInvalidID)
	}

	return restate.RunVoid(ctx, func(rctx restate.RunContext) error {
		if workspaceKeyOp(cmd.Op) {
			key, err := o.threadKey(rctx, a.TenantKey, a.Thread)
			if err != nil {
				return fmt.Errorf("workspace key: %w", err)
			}
			cmd.WorkspaceKey = key
		}
		body, err := proto.EncodeCommand(cmd)
		if err != nil {
			return restate.ToTerminalError(fmt.Errorf("encode command: %w", err))
		}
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

	msg := nats.NewMsg(subj)
	msg.Data = body
	natsx.InjectTrace(ctx, msg.Header)
	am, err := o.NC.RequestMsgWithContext(rctx, msg)
	if err != nil {
		return fmt.Errorf("request %s: %w", subj, err)
	}
	var ack proto.Ack
	if err := json.Unmarshal(am.Data, &ack); err != nil {
		return fmt.Errorf("decode ack: %w", err)
	}
	if !ack.Accepted {
		return errors.New("sandbox node did not accept the command")
	}
	return nil
}

// threadKey returns the thread's workspace key for one message. It is called
// from inside a Restate Run step, so the key is derived and used there and is
// never written to Restate state.
func (o *Object) threadKey(ctx context.Context, tenantKey tenancy.Key, thread string) (*proto.ThreadKey, error) {
	if o.Keys == nil {
		return nil, errors.New("sandbox session: workspace key manager is required")
	}
	store, err := natsx.WorkspaceBucket(ctx, o.JS, tenantKey, o.Keys)
	if err != nil {
		return nil, err
	}
	dek, wrapped, err := store.ThreadKey(ctx, thread)
	if err != nil {
		return nil, err
	}
	return proto.NewThreadKey(dek, wrapped), nil
}

// workspaceKeyOp reports whether a command may read or write the tenant's
// workspace, and therefore needs the thread's DEK.
func workspaceKeyOp(op proto.Op) bool {
	switch op {
	case proto.OpExec, proto.OpExport, proto.OpArchive:
		return true
	default:
		return false
	}
}

func (o *Object) bindStagingClaim(ctx restate.ObjectContext, tenantKey tenancy.Key, thread, claim, nodeID string) error {
	return restate.RunVoid(ctx, func(rctx restate.RunContext) error {
		if err := natsx.BindStagingClaimNode(rctx, o.JS, tenantKey, thread, claim, nodeID); err != nil {
			return fmt.Errorf("bind staging claim node: %w", err)
		}
		return nil
	}, restate.WithName("sandbox.bind_staging_claim"))
}

func (o *Object) endStagingClaim(ctx restate.ObjectContext, a Assignment) error {
	claim := a.ClaimID
	if claim == "" {
		claim = a.CommandID
	}
	if claim == "" {
		return nil
	}
	return restate.RunVoid(ctx, func(rctx restate.RunContext) error {
		if err := natsx.EndStagingClaim(rctx, o.JS, a.TenantKey, a.Thread, claim, time.Now().UTC()); err != nil {
			return fmt.Errorf("end staging claim: %w", err)
		}
		return nil
	}, restate.WithName("sandbox.end_staging_claim"))
}

// publishCreate asks any node with capacity for a VM. The JetStream message ID
// includes the journaled creation instant: a retried publish for one creation
// is deduplicated, while a sandbox recreated after expiry inside the stream's
// dedup window still reaches a node.
func (o *Object) publishCreate(ctx context.Context, create proto.CreateMsg) error {
	if err := natsx.BeginStagingClaim(ctx, o.JS, create.TenantKey, create.SessionID, create.Thread, create.CommandID, time.Now().UTC()); err != nil {
		return fmt.Errorf("record staging claim: %w", err)
	}
	key, err := o.threadKey(ctx, create.TenantKey, create.Thread)
	if err != nil {
		return fmt.Errorf("workspace key: %w", err)
	}
	create.WorkspaceKey = key
	body, err := proto.EncodeCreateMsg(create)
	if err != nil {
		return fmt.Errorf("encode create message: %w", err)
	}
	msgID := create.SessionID
	if !create.ExpiresAt.IsZero() {
		msgID = fmt.Sprintf("%s-%d", create.SessionID, create.ExpiresAt.UnixNano())
	}
	msg := nats.NewMsg(proto.SubjCreate)
	msg.Data = body
	natsx.InjectTrace(ctx, msg.Header)
	if _, err := o.JS.PublishMsg(ctx, msg, jetstream.WithMsgID(msgID)); err != nil {
		return fmt.Errorf("publish create message: %w", err)
	}
	return nil
}

// journaledNow records the creation instant in the journal, so a replay uses
// the same CreatedAt and the maximum-lifetime timer is stable.
func journaledNow(ctx restate.ObjectContext) (time.Time, error) {
	return restate.Run(ctx, func(restate.RunContext) (time.Time, error) {
		return time.Now().UTC(), nil
	})
}

// abandonClaim is Ensure's compensation when Restate cancels it while it
// waits for a node to claim the session: nothing the create message may
// start is left without an owner. It keeps waiting, up to claimTimeout, for
// the claim it asked for; a node that claims meanwhile gets its new sandbox
// destroyed at once. Either way the session ends with no claim pending (the
// next Ensure starts afresh) and Ensure returns the cancellation. A node that
// claims even later is refused as stale and its own backstop destroys the VM.
func (o *Object) abandonClaim(ctx restate.ObjectContext, sid string, a Assignment, wait *commandWait, cause error) error {
	ctx.Log().Info("sandbox: Ensure cancelled while waiting for a claim; compensating", "session", sid)
	res, outcome, _ := o.await(ctx, wait, restate.After(ctx, claimTimeout))
	if outcome == waitResult && natsx.ValidID(res.NodeID) {
		if bindErr := o.bindStagingClaim(ctx, a.TenantKey, a.Thread, a.CommandID, res.NodeID); bindErr != nil {
			return errors.Join(cause, bindErr)
		}
		a.NodeID = res.NodeID
		a.Status = StatusActive
		a.ClaimID = a.CommandID
		a.clearCommand()
		setAssignment(ctx, a)
		if err := o.destroyActive(ctx, sid, a); err != nil {
			ctx.Log().Warn("sandbox: destroy an abandoned claim's sandbox", "session", sid)
		}
		a.Status = StatusExpired
		a.Restored = false
		a.ClaimID = ""
		setAssignment(ctx, a)
		return cause
	}
	if err := o.endStagingClaim(ctx, a); err != nil {
		return errors.Join(cause, err)
	}
	setAssignment(ctx, Assignment{TenantKey: a.TenantKey, Thread: a.Thread, Gen: a.Gen, BackstopArchive: a.BackstopArchive})
	return cause
}

// interruptNode is Do's compensation when Restate cancels it while the node
// runs the command: it sends OpInterrupt without waiting for its result (the
// result is refused as stale), so the node job ends. A node that cannot be
// reached is only logged: the session's idle timer still bounds the VM.
func (o *Object) interruptNode(ctx restate.ObjectContext, sid string, a Assignment) {
	jobID, err := o.nextJobID(ctx, sid)
	if err != nil {
		return
	}
	command, err := newCommand(ctx)
	if err != nil {
		return
	}
	cmd := proto.Command{V: proto.ProtocolVersion, JobID: jobID, SessionID: sid, Thread: a.Thread, CommandID: command, Op: proto.OpInterrupt}
	if err := o.send(ctx, a, sid, cmd); err != nil {
		ctx.Log().Warn("sandbox: interrupt a cancelled command's node job", "session", sid)
	}
}

// clearPending forgets the command a Do or runOp call waited on, so a later
// result cannot be delivered to a finished command and a stale cancellation
// cannot end the next one.
func (o *Object) clearPending(ctx restate.ObjectContext) {
	a, err := getAssignment(ctx)
	if err != nil {
		return
	}
	a.clearCommand()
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
