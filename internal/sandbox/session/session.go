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

// Assignment is the session's view of where it runs. PendingAwakeable is the
// awakeable the current Ensure or Do call is waiting on; the bridge checks a
// result against it, so a stale or forged result cannot complete a command.
// CancelAwakeable is the one a running command waits on for a cancellation, so
// a Cancel reaches the command itself instead of queueing behind it.
//
// Gen is the activity generation: each Ensure and Do bumps it and schedules an
// Expire for that generation, so a superseded timer does nothing. CreatedAt
// starts the maximum-lifetime clock. Restored records that this sandbox was
// created from the thread's workspace archive; Ensure returns it once, and the
// run prefixes its first tool result with the restore notice. Image is the
// image the active sandbox was created with, so Ensure can refuse to keep
// serving an assignment the caller did not ask for.
type Assignment struct {
	TenantKey        tenancy.Key   `json:"tenant_key,omitzero"`
	Thread           string        `json:"thread,omitempty"`
	Image            string        `json:"image,omitempty"`
	NodeID           string        `json:"node_id"`
	Status           string        `json:"status"`
	Gen              int           `json:"gen,omitempty"`
	CreatedAt        time.Time     `json:"created_at,omitzero"`
	IdleTimeout      time.Duration `json:"idle_timeout,omitempty"`
	MaxLifetime      time.Duration `json:"max_lifetime,omitempty"`
	Restored         bool          `json:"restored,omitempty"`
	PendingAwakeable string        `json:"pending_awakeable"`
	CancelAwakeable  string        `json:"cancel_awakeable,omitempty"`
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
func (o *Object) Ensure(ctx restate.ObjectContext, req EnsureRequest) (Assignment, error) {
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
		a.PendingAwakeable = ""
		a.CancelAwakeable = ""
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
	restored, err := o.restoreArchive(ctx, req.TenantKey, req.Thread, &files)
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
	aw := restate.Awakeable[proto.Result](ctx)
	a = Assignment{
		TenantKey:        req.TenantKey,
		Thread:           req.Thread,
		Image:            req.Image,
		Status:           StatusPending,
		Gen:              prevGen + 1,
		CreatedAt:        createdAt,
		IdleTimeout:      idle,
		MaxLifetime:      maximum,
		Restored:         restored,
		PendingAwakeable: aw.Id(),
	}
	setAssignment(ctx, a)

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
		AwakeableID: aw.Id(),
		IdleTimeout: idle,
		MaxLifetime: maximum,
		ExpiresAt:   expiresAt,
		Files:       files,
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
		setAssignment(ctx, Assignment{TenantKey: req.TenantKey, Thread: req.Thread})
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

	if err := o.send(ctx, a, sid, cmd); err != nil {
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
		// The run cancelled this command. Its node job is interrupted by the
		// run's OpInterrupt next; the sandbox and its files stay.
		return o.touchResult(ctx, a, proto.Result{Error: CancelSignal})
	case restate.AfterFuture:
		return o.touchResult(ctx, a, proto.Result{Error: "sandbox timeout"})
	}
	res, terr := aw.Result()
	if terr != nil {
		return proto.Result{}, terr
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
// The cancel path uses it instead of Destroy.
func (o *Object) Interrupt(ctx restate.ObjectContext) error {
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
	a.PendingAwakeable = ""
	a.CancelAwakeable = ""
	setAssignment(ctx, a)
	return nil
}

// MarkExpired records that sandboxd's backstop archived and destroyed the
// sandbox. The bridge calls it on an expired result. The next Ensure restores
// the archive.
func (o *Object) MarkExpired(ctx restate.ObjectContext) error {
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
	a.Status = StatusExpired
	a.Restored = false
	a.PendingAwakeable = ""
	a.CancelAwakeable = ""
	setAssignment(ctx, a)
	return nil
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
func (o *Object) restoreArchive(ctx restate.ObjectContext, tenantKey tenancy.Key, thread string, files *[]proto.StageFile) (bool, error) {
	if thread == "" {
		return false, nil
	}
	exists, err := restate.Run(ctx, func(rctx restate.RunContext) (bool, error) {
		store, err := natsx.WorkspaceBucket(rctx, o.JS, tenantKey, o.Keys)
		if err != nil {
			return false, err
		}
		_, err = store.Stat(rctx, tenantKey, thread, workspaceArchiveKey(thread))
		if errors.Is(err, jetstream.ErrObjectNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return true, nil
	})
	if err != nil || !exists {
		return false, err
	}
	restored := make([]proto.StageFile, 0, len(*files)+1)
	restored = append(restored, proto.StageFile{ObjectKey: workspaceArchiveKey(thread), Unpack: true})
	*files = append(restored, *files...)
	return true, nil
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
	return nil
}

// runOp sends one non-exec operation and waits for the node's result.
func (o *Object) runOp(ctx restate.ObjectContext, sid string, a Assignment, op proto.Op, timeout time.Duration) (proto.Result, error) {
	jobID, err := o.nextJobID(ctx, sid)
	if err != nil {
		return proto.Result{}, err
	}
	aw := restate.Awakeable[proto.Result](ctx)
	a.PendingAwakeable = aw.Id()
	setAssignment(ctx, a)
	defer o.clearPending(ctx)

	cmd := proto.Command{
		JobID:       jobID,
		SessionID:   sid,
		Thread:      a.Thread,
		AwakeableID: aw.Id(),
		Op:          op,
	}
	if err := o.send(ctx, a, sid, cmd); err != nil {
		return proto.Result{}, err
	}
	after := restate.After(ctx, timeout+execGrace)
	if first, terr := restate.WaitFirst(ctx, aw, after); terr != nil {
		return proto.Result{}, terr
	} else if _, timedOut := first.(restate.AfterFuture); timedOut {
		return proto.Result{Error: "sandbox timeout"}, nil
	}
	return aw.Result()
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

// publishCreate asks any node with capacity for a VM. The JetStream message ID
// includes the journaled creation instant: a retried publish for one creation
// is deduplicated, while a sandbox recreated after expiry inside the stream's
// dedup window still reaches a node.
func (o *Object) publishCreate(ctx context.Context, create proto.CreateMsg) error {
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
