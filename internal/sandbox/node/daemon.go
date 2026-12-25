package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/laenenai/agent-runtime/internal/keyring"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/envd"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

const (
	heartbeatInterval = 10 * time.Second

	// commandTimeout bounds one command end to end, including an exec that
	// envd itself times out. It is the outer deadline, not the exec timeout.
	commandTimeout = proto.MaxExecTimeout + 30*time.Second

	// startTimeout bounds booting a VM and staging its input files, so a
	// backend that hangs cannot stall the claim loop forever.
	startTimeout = 5 * time.Minute

	// defaultSandboxIdleTimeout and defaultSandboxMaxLifetime apply when a
	// CreateMsg does not carry the effective limits. The runtime normally
	// supplies them; the node still needs a bound if it does not.
	defaultSandboxIdleTimeout = 15 * time.Minute
	defaultSandboxMaxLifetime = 8 * time.Hour

	// maxReadFileBytes caps what OpReadFile returns inline. The result is
	// published as one NATS message, whose default maximum payload is 1 MiB,
	// and JSON base64 expands bytes by a third. Larger files go through
	// OpExport.
	maxReadFileBytes = 256 << 10

	// fullOutputObject and exportObject are the key prefixes sandboxd writes
	// to in the tenant's workspace bucket.
	fullOutputObject = "outputs/"
	exportObject     = "artifacts/"

	// archiveObject is the thread's workspace archive prefix. The full key is
	// archiveObject + <thread> + "/workspace.tar.gz".
	archiveObject = "threads/"

	// maxArchiveBytes caps a workspace archive at 500 MiB. A larger workspace
	// is reported as not saved rather than uploaded.
	maxArchiveBytes = 500 << 20

	// Sandbox span names. The daemon opens server spans around the operations
	// a session sends it.
	spanEnsure  = "sandbox.ensure"
	spanExec    = "sandbox.exec"
	spanArchive = "sandbox.archive"
)

// backstopGrace is how long past a sandbox's idle or maximum lifetime the node
// waits before acting. Restate's own timer normally fires first; the grace
// keeps the backstop from racing it. Both this and reapInterval are variables
// so tests can shorten them.
var (
	backstopGrace = 5 * time.Minute
	reapInterval  = 30 * time.Second
)

// The backstop's archive-confirmation window: after an expired sandbox
// staged its workspace archive, the node republishes the expiry with
// backoff and keeps the VM — the only other copy of the workspace — alive
// until the runtime confirms the archive is durably finalized
// (SandboxSession/MarkExpired's FinalizeStaged on the confirmation subject).
// Resources are bounded, so the window is too: past it the VM is destroyed
// anyway and the loss is recorded. All three are variables so tests shorten
// them; production always uses the defaults.
var (
	backstopConfirmWindow   = 2 * time.Minute
	backstopConfirmRetry    = 2 * time.Second
	backstopConfirmRetryMax = 15 * time.Second
)

// ackWait is how long JetStream waits for a session claim to be acknowledged. A
// session is acked only after its VM booted and its files were staged, which
// routinely takes longer; the claim loop sends in-progress acks until then, so
// a slow boot cannot cause a redelivery and a second VM. It is a variable so a
// test can shorten it; production always uses the default.
var ackWait = 2 * time.Minute

// errInvalidPath reports a workspace path that could climb out of the
// workspace or name an object-store key with "." or ".." segments.
var errInvalidPath = errors.New("sandboxd: invalid workspace path")

// Config identifies one node and how much work it will take.
type Config struct {
	// NodeID is the NATS identity of this node; it is part of every subject
	// the node publishes or subscribes to.
	NodeID string
	// Capacity is the maximum number of concurrent sandbox sessions.
	Capacity int
}

// Daemon claims sessions from NATS, runs their VMs and serves their commands.
type Daemon struct {
	cfg Config
	nc  *nats.Conn
	js  jetstream.JetStream
	vms VMManager
	log *slog.Logger

	mu       sync.Mutex
	sessions map[string]*session
	jobs     sync.WaitGroup
	// failedStarts counts VM starts that failed since the last heartbeat; the
	// heartbeat reports it on agentruntime.sandboxes{state=failed}.
	failedStarts atomic.Int64

	// free is signalled when a session ends, so a Run loop waiting for
	// capacity wakes up instead of polling.
	free chan struct{}
}

// New returns a daemon. Its Run claims sessions until ctx ends.
func New(cfg Config, nc *nats.Conn, js jetstream.JetStream, vms VMManager) *Daemon {
	return &Daemon{
		cfg:      cfg,
		nc:       nc,
		js:       js,
		vms:      vms,
		log:      slog.Default(),
		sessions: make(map[string]*session),
		free:     make(chan struct{}, 1),
	}
}

// backendNamer is an optional interface a VM manager implements to name its
// backend for spans and metrics.
type backendNamer interface{ Backend() string }

// backendName returns the span and metric name of the backend behind vms.
func backendName(vms VMManager) telemetry.Backend {
	if n, ok := vms.(backendNamer); ok {
		switch name := n.Backend(); name {
		case string(telemetry.BackendLocal):
			return telemetry.BackendLocal
		case string(telemetry.BackendDocker):
			return telemetry.BackendDocker
		case string(telemetry.BackendFirecracker):
			return telemetry.BackendFirecracker
		}
	}
	return telemetry.Backend("unknown")
}

// startSpan opens one sandbox server span carrying the node, backend and image.
func (d *Daemon) startSpan(ctx context.Context, name, image string) (context.Context, trace.Span) {
	return otel.Tracer("agent-runtime/sandboxd").Start(ctx, name,
		trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(
			attribute.String(telemetry.AttrNode, d.cfg.NodeID),
			attribute.String(telemetry.AttrSandboxBackend, string(backendName(d.vms))),
			attribute.String(telemetry.AttrImage, image),
		),
	)
}

// Run claims and serves sessions until ctx is cancelled. On the way out it
// destroys every VM this node still holds: a sandbox must not outlive the
// daemon that owns it.
func (d *Daemon) Run(ctx context.Context) error {
	if !natsx.ValidID(d.cfg.NodeID) {
		return fmt.Errorf("sandboxd: node id: %w", natsx.ErrInvalidID)
	}
	if d.cfg.Capacity <= 0 {
		return errors.New("sandboxd: capacity must be positive")
	}
	if d.nc == nil || d.js == nil || d.vms == nil {
		return errors.New("sandboxd: missing NATS connection, JetStream or VM manager")
	}
	defer d.shutdown(ctx)

	// The core creates the durable consumer at startup. A node only looks it
	// up: a compromised node must not be able to create, redefine or delete
	// the work queue's consumer.
	cons, err := d.js.Consumer(ctx, natsx.StreamSandboxSessions, natsx.SandboxConsumer)
	if err != nil {
		return fmt.Errorf("sandboxd: consumer %s: %w", natsx.SandboxConsumer, err)
	}

	go d.heartbeat(ctx)
	go d.reap(ctx)

	for {
		if ctx.Err() != nil {
			return nil
		}
		if d.active() >= d.cfg.Capacity {
			select {
			case <-ctx.Done():
				return nil
			case <-d.free:
			}
			continue
		}

		batch, err := cons.Fetch(1, jetstream.FetchMaxWait(time.Second))
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			d.log.Warn("sandboxd: fetch", "error", err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(250 * time.Millisecond):
			}
			continue
		}
		for msg := range batch.Messages() {
			d.createSession(ctx, msg)
		}
		if err := batch.Error(); err != nil && !errors.Is(err, nats.ErrTimeout) && ctx.Err() == nil {
			d.log.Warn("sandboxd: fetch", "error", err)
		}
	}
}

// createSession handles one message from the work queue. The message is acked
// only once the VM is running, the files are staged and the assignment is
// published; a transient failure is redelivered instead of losing the session.
func (d *Daemon) createSession(ctx context.Context, msg jetstream.Msg) {
	cm, err := proto.DecodeCreateMsg(msg.Data())
	if err != nil {
		d.log.Warn("sandboxd: rejecting create message", "error", err)
		_ = msg.Term()
		return
	}
	if err := validateCreate(cm); err != nil {
		d.log.Warn("sandboxd: rejecting create message", "error", err)
		_ = msg.Term()
		return
	}
	ctx = natsx.ExtractTrace(ctx, msg.Headers())
	ctx, span := d.startSpan(ctx, spanEnsure, cm.Image)
	defer span.End()

	// A redelivery for a session this node already holds is still an
	// assignment request: answer it with the new command id and keep the VM.
	if s := d.session(cm.SessionID); s != nil {
		s.mu.Lock()
		s.claimID = cm.CommandID
		s.mu.Unlock()
		if err := d.publishAssigned(ctx, cm); err != nil {
			d.log.Warn("sandboxd: publish assignment", "error", err)
			_ = msg.NakWithDelay(2 * time.Second)
			return
		}
		_ = msg.Ack()
		return
	}

	// Booting the VM and staging its files can outlast ackWait. Keep the claim
	// alive until it is acked so the server cannot hand it to another node.
	stopClaim := keepClaim(ctx, msg)
	defer stopClaim()

	startCtx, cancelStart := context.WithTimeout(ctx, startTimeout)
	started := time.Now()
	vm, err := d.vms.Start(startCtx, VMSpec{
		SessionID: cm.SessionID,
		Tenant:    cm.TenantKey.String(),
		Image:     cm.Image,
	})
	telemetry.Metrics().SandboxStart.Record(ctx, cm.AppName, backendName(d.vms), telemetry.Image(cm.Image), time.Since(started))
	if err != nil {
		cancelStart()
		d.failedStarts.Add(1)
		d.log.Warn("sandboxd: start vm", "session", cm.SessionID, "error", err)
		_ = msg.NakWithDelay(2 * time.Second)
		return
	}

	idle := cm.IdleTimeout
	if idle <= 0 {
		idle = defaultSandboxIdleTimeout
	}
	maximum := cm.MaxLifetime
	if maximum <= 0 {
		maximum = defaultSandboxMaxLifetime
	}
	// validateCreate proved the key is present and belongs to this tenant
	// and thread; the node keeps it in memory for the session's lifetime and
	// destroys it when the sandbox is destroyed.
	dek, _ := cm.WorkspaceKey.DEK()
	wrapped, _ := cm.WorkspaceKey.Wrapped()

	now := time.Now()
	s := &session{
		id:           cm.SessionID,
		claimID:      cm.CommandID,
		tenant:       cm.TenantKey,
		thread:       cm.Thread,
		image:        cm.Image,
		dek:          dek,
		wrapped:      wrapped,
		vm:           vm,
		ctx:          ctx,
		createdAt:    now,
		lastActivity: now,
		idleTimeout:  idle,
		maxLifetime:  maximum,
		results:      make(map[string]proto.Result),
		running:      make(map[string]bool),
	}
	err = d.stage(startCtx, vm, cm, s)
	cancelStart()
	if err != nil {
		d.log.Warn("sandboxd: stage files", "session", cm.SessionID, "error", err)
		d.destroyVM(ctx, vm)
		_ = msg.NakWithDelay(2 * time.Second)
		return
	}

	// Subscribe before publishing the assignment: a command that arrives the
	// moment the session becomes active must never find no responders.
	sub, err := d.nc.Subscribe(proto.SubjCmd(d.cfg.NodeID, cm.SessionID), func(m *nats.Msg) {
		d.handleCommand(ctx, m, s)
	})
	if err != nil {
		d.log.Warn("sandboxd: subscribe commands", "session", cm.SessionID, "error", err)
		d.destroyVM(ctx, vm)
		_ = msg.NakWithDelay(2 * time.Second)
		return
	}
	s.sub = sub
	d.addSession(s)

	if err := d.publishAssigned(ctx, cm); err != nil {
		d.log.Warn("sandboxd: publish assignment", "session", cm.SessionID, "error", err)
		d.forgetSession(s)
		d.destroyVM(ctx, vm)
		_ = msg.NakWithDelay(2 * time.Second)
		return
	}
	_ = msg.Ack()
}

// keepClaim sends in-progress acknowledgements for msg until the returned stop
// function is called. A claim is acknowledged only after its VM booted and its
// files were staged, and that can outlast ackWait; without these the server
// redelivers the claim and another node starts a second VM for the same
// session. The interval is a quarter of the ack window, so 30 s at the
// production setting.
func keepClaim(ctx context.Context, msg jetstream.Msg) (stop func()) {
	interval := ackWait / 4
	if interval < 100*time.Millisecond {
		interval = 100 * time.Millisecond
	}
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := msg.InProgress(); err != nil {
					return
				}
			}
		}
	}()
	return func() {
		close(done)
		<-stopped
	}
}

// workspace returns the session's sealed view of the tenant's workspace: the
// node has no key manager, so it encrypts and decrypts with the DEK it was
// given for this thread only.
//
// The returned DEK is a copy owned by the call, which must destroy it when the
// operation ends; the session's own copy is zeroized when the sandbox is
// destroyed, and an operation already in flight must not lose its key under it.
func (d *Daemon) workspace(ctx context.Context, s *session) (*natsx.SealedStore, keyring.DEK, string, error) {
	dek, wrapped, generation, err := s.workspaceKey()
	if err != nil {
		return nil, keyring.DEK{}, "", err
	}
	store, err := natsx.WorkspaceBucket(ctx, d.js, s.tenant, nil)
	if err != nil {
		dek.Destroy()
		return nil, keyring.DEK{}, "", err
	}
	view, err := store.WithSessionKey(s.thread, generation, dek, wrapped)
	if err != nil {
		dek.Destroy()
		return nil, keyring.DEK{}, "", err
	}
	return view, dek, generation, nil
}

// checkCommandKey refuses a command that carries a key other than this
// session's. Commands that may touch the workspace carry it so a node never
// acts on a thread it holds no key for; the key itself is the one CreateMsg
// delivered.
func checkCommandKey(cmd proto.Command, s *session) error {
	if cmd.WorkspaceKey == nil {
		return nil
	}
	dek, ok := cmd.WorkspaceKey.DEK()
	wrapped, okWrapped := cmd.WorkspaceKey.Wrapped()
	if !ok || !okWrapped {
		return natsx.ErrNoWorkspaceKey
	}
	if err := natsx.ValidateThreadKey(s.tenant, s.thread, dek, wrapped); err != nil {
		return err
	}
	sessionKey, _, _, err := s.workspaceKey()
	if err != nil {
		return err
	}
	defer sessionKey.Destroy()
	if !dek.Equal(sessionKey) {
		return natsx.ErrWorkspaceKeyMismatch
	}
	return nil
}

// stage copies each input from the tenant's workspace bucket into the VM's
// workspace. The object store is the only place a node reads inputs from: the
// sandbox itself has no network.
func (d *Daemon) stage(ctx context.Context, vm VM, cm proto.CreateMsg, s *session) error {
	if len(cm.Files) == 0 {
		return nil
	}
	store, dek, _, err := d.workspace(ctx, s)
	if err != nil {
		return err
	}
	defer dek.Destroy()
	for _, f := range cm.Files {
		obj, err := store.Get(ctx, s.tenant, s.thread, f.ObjectKey)
		if err != nil {
			return fmt.Errorf("get object: %w", err)
		}
		if f.Unpack {
			err = vm.Envd().Restore(ctx, obj)
		} else {
			err = vm.Envd().WriteFile(ctx, f.Path, obj)
		}
		_ = obj.Close()
		if err != nil {
			return fmt.Errorf("stage file: %w", err)
		}
	}
	return nil
}

// handleCommand answers a command and starts it. The reply is sent before any
// work begins, so a caller that was accepted knows not to retry.
func (d *Daemon) handleCommand(ctx context.Context, m *nats.Msg, s *session) {
	ctx = natsx.ExtractTrace(ctx, m.Header)
	cmd, err := proto.DecodeCommand(m.Data)
	if err != nil {
		d.reply(m, proto.Ack{Error: "invalid command"})
		return
	}
	if err := validateCommand(cmd, s.id, s.thread); err != nil {
		d.reply(m, proto.Ack{Error: "invalid command"})
		return
	}
	if err := checkCommandKey(cmd, s); err != nil {
		d.reply(m, proto.Ack{Error: "invalid command"})
		return
	}
	s.activity()

	s.mu.Lock()
	cached, done := s.results[cmd.JobID]
	switch {
	case done:
		s.mu.Unlock()
		d.reply(m, proto.Ack{Accepted: true})
		d.republish(ctx, s, cached)
		return
	case s.running[cmd.JobID]:
		// The first delivery is still executing. The repeat is acknowledged
		// and dropped; its result is published once by the first delivery.
		s.mu.Unlock()
		d.reply(m, proto.Ack{Accepted: true})
		return
	default:
		s.running[cmd.JobID] = true
	}
	s.mu.Unlock()

	d.reply(m, proto.Ack{Accepted: true})
	d.jobs.Add(1)
	go d.runCommand(ctx, s, cmd)
}

// runCommand executes one command and publishes its result. A JobID runs at
// most once per session; repeats are served from the result cache.
func (d *Daemon) runCommand(ctx context.Context, s *session, cmd proto.Command) {
	defer d.jobs.Done()
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()

	res := proto.Result{
		Kind:      proto.ResultCommand,
		NodeID:    d.cfg.NodeID,
		JobID:     cmd.JobID,
		SessionID: s.id,
		CommandID: cmd.CommandID,
	}
	switch cmd.Op {
	case proto.OpExec:
		ectx, span := d.startSpan(ctx, spanExec, s.image)
		d.runExec(ectx, s, cmd, &res)
		span.End()
	case proto.OpWriteFile:
		if err := s.vm.Envd().WriteFile(ctx, cmd.Path, bytes.NewReader(cmd.Data)); err != nil {
			res.Error = operationError("write file", err)
			d.log.Warn("sandboxd: write file", "error", err)
		}
	case proto.OpReadFile:
		d.readFile(ctx, s, cmd.Path, &res)
	case proto.OpList:
		files, err := s.vm.Envd().List(ctx, cmd.Path)
		if err != nil {
			res.Error = operationError("list", err)
			d.log.Warn("sandboxd: list", "error", err)
		} else {
			res.Files = files
		}
	case proto.OpExport:
		d.exportFile(ctx, s, cmd, &res)
	case proto.OpArchive:
		actx, span := d.startSpan(ctx, spanArchive, s.image)
		d.archiveWorkspace(actx, s, &res)
		span.End()
	case proto.OpInterrupt:
		if err := s.vm.Envd().Interrupt(ctx); err != nil {
			res.Error = "sandboxd: interrupt failed"
			d.log.Warn("sandboxd: interrupt", "session", s.id, "error", err)
		}
	case proto.OpDestroy:
		if err := s.vm.Destroy(ctx); err != nil {
			res.Error = "sandboxd: destroy failed"
			d.log.Warn("sandboxd: destroy session", "session", s.id, "error", err)
		}
		d.forgetSession(s)
	}

	s.mu.Lock()
	s.results[cmd.JobID] = res
	delete(s.running, cmd.JobID)
	s.mu.Unlock()
	d.republish(ctx, s, res)
}

// runExec streams one exec call, publishing each frame as it arrives and
// capping what the result carries. The full output goes to the object store
// when it is too long for the result.
func (d *Daemon) runExec(ctx context.Context, s *session, cmd proto.Command, res *proto.Result) {
	// The whole stream is buffered on disk so a truncated result can still
	// point at the complete output. Holding it in memory would let megabytes
	// of model-generated output grow with the daemon's heap.
	full, err := os.CreateTemp("", "sandboxd-output-*.log")
	if err != nil {
		res.Error = "sandboxd: cannot buffer output"
		d.log.Warn("sandboxd: buffer output", "error", err)
		return
	}
	defer func() {
		_ = full.Close()
		_ = os.Remove(full.Name())
	}()

	var out, errs streamCap
	exit, err := s.vm.Envd().Exec(ctx, *cmd.Exec, func(f proto.OutputFrame) {
		s.activity()
		if f.Data != "" {
			_, _ = full.WriteString(f.Data)
			switch f.Stream {
			case "stdout":
				out.add(f.Data)
			case "stderr":
				errs.add(f.Data)
			}
		}
		d.publishFrame(s.id, cmd.JobID, f)
	})
	if err != nil {
		res.Error = "sandboxd: exec failed"
		d.log.Warn("sandboxd: exec", "error", err)
		return
	}

	res.Exit = &exit
	res.Stdout = string(out.buf)
	res.Stderr = string(errs.buf)
	res.Truncated = out.truncated() || errs.truncated()
	if !res.Truncated {
		return
	}

	key := fullOutputObject + s.id + "/" + cmd.JobID + ".log"
	store, dek, _, err := d.workspace(ctx, s)
	if err != nil {
		res.Error = "sandboxd: store full output failed"
		d.log.Warn("sandboxd: store full output", "error", err)
		return
	}
	defer dek.Destroy()
	if _, err := full.Seek(0, io.SeekStart); err != nil {
		res.Error = "sandboxd: store full output failed"
		d.log.Warn("sandboxd: rewind output", "error", err)
		return
	}
	info, err := store.Put(ctx, s.tenant, s.thread, key, full)
	if err != nil {
		res.Error = "sandboxd: store full output failed"
		d.log.Warn("sandboxd: store full output", "error", err)
		return
	}
	res.FullOutputKey = key
	res.Staged = info.Staged
}

func (d *Daemon) readFile(ctx context.Context, s *session, p string, res *proto.Result) {
	rc, err := s.vm.Envd().ReadFile(ctx, p)
	if err != nil {
		res.Error = operationError("read file", err)
		d.log.Warn("sandboxd: read file", "error", err)
		return
	}
	defer func() { _ = rc.Close() }()

	data, err := io.ReadAll(io.LimitReader(rc, maxReadFileBytes+1))
	if err != nil {
		res.Error = "sandboxd: read file failed"
		d.log.Warn("sandboxd: read file", "error", err)
		return
	}
	if len(data) > maxReadFileBytes {
		res.Error = "sandboxd: file too large to return; export it instead"
		return
	}
	res.Data = data
}

// archiveWorkspace streams the workspace archive into the thread's archive
// key. It is buffered on disk first so a workspace over the 500 MiB limit is
// reported without uploading a partial object.
func (d *Daemon) archiveWorkspace(ctx context.Context, s *session, res *proto.Result) {
	if s.thread == "" {
		res.Error = "sandboxd: archive failed"
		return
	}
	key, staged, tooLarge, err := d.writeArchive(ctx, s, archiveObject+s.thread+"/workspace.tar.gz")
	if err != nil {
		res.Error = "sandboxd: archive failed"
		d.log.Warn("sandboxd: archive", "session", s.id, "error", err)
		return
	}
	if tooLarge {
		res.ArchiveTooLarge = true
		return
	}
	res.ArchiveKey = key
	res.Staged = staged
}

// writeArchive downloads the workspace archive and puts it in the tenant's
// workspace bucket under key. It reports tooLarge instead of uploading when
// the limit is crossed.
func (d *Daemon) writeArchive(ctx context.Context, s *session, key string) (written string, staged *natsx.StagedObject, tooLarge bool, err error) {
	store, dek, _, err := d.workspace(ctx, s)
	if err != nil {
		return "", nil, false, err
	}
	defer dek.Destroy()
	return d.writeArchiveWithStore(ctx, s, store, key)
}

// writeBackstopArchive takes the claim and workspace view before any archive
// I/O. A claim redelivery during that I/O therefore cannot pair an expiry for
// one generation with chunks staged under another.
func (d *Daemon) writeBackstopArchive(ctx context.Context, s *session) (written string, staged *natsx.StagedObject, claim string, tooLarge bool, err error) {
	store, dek, claim, err := d.workspace(ctx, s)
	if err != nil {
		return "", nil, claim, false, err
	}
	defer dek.Destroy()
	key := proto.BackstopArchiveKey(s.thread, claim)
	if key == "" {
		return "", nil, claim, false, nil
	}
	written, staged, tooLarge, err = d.writeArchiveWithStore(ctx, s, store, key)
	return written, staged, claim, tooLarge, err
}

func (d *Daemon) writeArchiveWithStore(ctx context.Context, s *session, store *natsx.SealedStore, key string) (written string, staged *natsx.StagedObject, tooLarge bool, err error) {
	rc, err := s.vm.Envd().Archive(ctx)
	if err != nil {
		return "", nil, false, err
	}
	defer func() { _ = rc.Close() }()

	tmp, err := os.CreateTemp("", "sandboxd-archive-*.tar.gz")
	if err != nil {
		return "", nil, false, err
	}
	name := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(name)
	}()

	n, err := io.Copy(tmp, io.LimitReader(rc, maxArchiveBytes+1))
	if err != nil {
		return "", nil, false, err
	}
	if n > maxArchiveBytes {
		return "", nil, true, nil
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return "", nil, false, err
	}
	info, err := store.Put(ctx, s.tenant, s.thread, key, tmp)
	if err != nil {
		return "", nil, false, err
	}
	return key, info.Staged, false, nil
}

// exportFile copies one workspace file into the tenant's workspace bucket
// under artifacts/<thread>/<run>/<path>, streaming it rather than buffering
// it. A thread's artifacts are scoped by both IDs, so one run cannot overwrite
// another's file and /get can find the newest run that exported a path.
func (d *Daemon) exportFile(ctx context.Context, s *session, cmd proto.Command, res *proto.Result) {
	name, err := cleanWorkspacePath(cmd.Path)
	if err != nil || name == "" {
		res.Error = "sandboxd: path not allowed"
		return
	}
	rc, err := s.vm.Envd().ReadFile(ctx, name)
	if err != nil {
		res.Error = operationError("export", err)
		d.log.Warn("sandboxd: export", "error", err)
		return
	}
	defer func() { _ = rc.Close() }()

	store, dek, _, err := d.workspace(ctx, s)
	if err != nil {
		res.Error = "sandboxd: export failed"
		d.log.Warn("sandboxd: export", "error", err)
		return
	}
	defer dek.Destroy()
	key := exportObject + cmd.Thread + "/" + cmd.RunID + "/" + name
	info, err := store.Put(ctx, s.tenant, s.thread, key, rc)
	if err != nil {
		res.Error = "sandboxd: export failed"
		d.log.Warn("sandboxd: export", "error", err)
		return
	}
	res.ExportKey = key
	res.Staged = info.Staged
}

// publishFrame sends one output frame to the session's ephemeral output
// subject, tagged with the job it belongs to.
func (d *Daemon) publishFrame(sid, jobID string, f proto.OutputFrame) {
	wire := struct {
		JobID string `json:"job_id"`
		proto.OutputFrame
	}{JobID: jobID, OutputFrame: f}

	b, err := json.Marshal(wire)
	if err != nil {
		return
	}
	_ = d.nc.Publish(proto.SubjOut(d.cfg.NodeID, sid), b)
}

// publishAssigned tells the waiting SandboxSession which node claimed it.
func (d *Daemon) publishAssigned(ctx context.Context, cm proto.CreateMsg) error {
	return d.publishResult(ctx, cm.SessionID, proto.Result{
		Kind:      proto.ResultAssigned,
		NodeID:    d.cfg.NodeID,
		SessionID: cm.SessionID,
		CommandID: cm.CommandID,
	})
}

// publishResult publishes a result to the session's result subject. A fresh
// command result carries "<session>-<job>" as the JetStream message ID, so a
// node that publishes it twice stores it once; the session is part of the ID
// because JobIDs are only unique within a session's command sequence. An
// assignment and the re-publication of a cached result carry no message ID:
// each is a distinct answer that must reach its own waiter.
func (d *Daemon) publishResult(ctx context.Context, sid string, res proto.Result) error {
	subj := proto.SubjResult(d.cfg.NodeID, sid)
	if subj == "" {
		return fmt.Errorf("sandboxd: result subject: %w", natsx.ErrInvalidID)
	}
	res.V = proto.ProtocolVersion
	b, err := json.Marshal(res)
	if err != nil {
		return fmt.Errorf("sandboxd: encode result: %w", err)
	}
	var opts []jetstream.PublishOpt
	if res.Kind == proto.ResultCommand && res.JobID != "" {
		opts = append(opts, jetstream.WithMsgID(res.SessionID+"-"+res.JobID))
	}
	if _, err := d.js.Publish(ctx, subj, b, opts...); err != nil {
		return fmt.Errorf("sandboxd: publish result: %w", err)
	}
	return nil
}

// republish publishes a finished result to whoever asked for it, using a
// context that survives a cancelled command: the caller still wants its answer.
func (d *Daemon) republish(ctx context.Context, s *session, res proto.Result) {
	if s.ctx.Err() != nil {
		return
	}
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := d.publishResult(pctx, s.id, res); err != nil {
		d.log.Warn("sandboxd: publish result", "error", err)
	}
}

func (d *Daemon) reply(m *nats.Msg, ack proto.Ack) {
	b, err := json.Marshal(ack)
	if err != nil {
		return
	}
	_ = m.Respond(b)
}

// reap is sandboxd's backstop: every reapInterval it archives and destroys any
// sandbox whose idle timeout or maximum lifetime plus grace has passed, and
// publishes an expired result so the bridge can move the SandboxSession to
// expired. Restate's own timer normally fires first; this covers a lost timer
// or a Restate outage, and it is the reason a sandbox can never outlive its
// limit.
func (d *Daemon) reap(ctx context.Context) {
	ticker := time.NewTicker(reapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.reapOnce(ctx)
		}
	}
}

func (d *Daemon) reapOnce(ctx context.Context) {
	d.mu.Lock()
	sessions := make([]*session, 0, len(d.sessions))
	for _, s := range d.sessions {
		sessions = append(sessions, s)
	}
	d.mu.Unlock()

	now := time.Now()
	for _, s := range sessions {
		if !s.shouldExpire(now) {
			continue
		}
		d.expireSession(ctx, s)
	}
}

// expireSession archives and destroys one sandbox, then reports it on the
// result subject. When the expiry staged an archive, the VM — the only other
// copy of the workspace — is not destroyed until the runtime confirms the
// archive is durably finalized, for at most the confirmation window; an
// archive failure is logged but does not extend the sandbox's lifetime
// further: the maximum is a hard bound.
func (d *Daemon) expireSession(ctx context.Context, s *session) {
	s.mu.Lock()
	if s.expiring || len(s.running) > 0 {
		s.mu.Unlock()
		return
	}
	s.expiring = true
	s.mu.Unlock()

	// The backstop is expected to lose the race to Restate's timer; WARN is
	// for the operator, because a run here means a timer did not fire.
	d.log.Warn("sandboxd: backstop expired sandbox", "session", s.id)
	// The backstop archive is fenced by the claim: the node cannot tell
	// whether its claim is still the session's, so it never writes the
	// thread's workspace archive. The session restores this one only when the
	// expiry naming it is for its current claim.
	archived, staged, claim, tooLarge, err := d.writeBackstopArchive(ctx, s)
	switch {
	case err != nil:
		d.log.Warn("sandboxd: backstop archive", "session", s.id, "error", err)
	case archived == "" && !tooLarge:
		d.log.Warn("sandboxd: backstop archive skipped: no valid claim", "session", s.id)
	}
	res := proto.Result{
		Kind:       proto.ResultExpired,
		NodeID:     d.cfg.NodeID,
		SessionID:  s.id,
		CommandID:  claim,
		ArchiveKey: archived,
		Staged:     staged,
	}
	// An archive was staged: hold the VM until the runtime confirms it is
	// durably finalized, retrying the expiry publication with backoff.
	// Without one there is nothing to protect; the expiry is published once.
	if staged != nil {
		if !d.awaitArchiveFinalized(ctx, s, res) {
			// The window passed without a confirmation. Resources are
			// bounded: destroy anyway, and record the loss.
			d.log.Error("sandboxd: backstop archive lost: finalize unconfirmed; destroying the sandbox",
				"session", s.id, "reason", string(telemetry.BackstopArchiveLostUnconfirmed))
			telemetry.NewBackstopArchiveLostCounter(nil).Add(ctx, telemetry.BackstopArchiveLostUnconfirmed)
		}
	} else if err := d.publishResult(ctx, s.id, res); err != nil {
		d.log.Warn("sandboxd: publish expired", "session", s.id, "error", err)
	}
	d.destroyVM(ctx, s.vm)
	d.forgetSession(s)
}

// awaitArchiveFinalized publishes the expired result and then waits for the
// runtime's confirmation that the archive the result carries is durably
// finalized, republishing with backoff so a lost result gets another
// chance. It returns true once the confirmation for this expiry's claim
// arrived, and false when the confirmation window passed (or the subject or
// subscription could not be used), which means the caller must destroy the
// sandbox anyway and record the loss. The runtime publishes the
// confirmation on proto.SubjArchived after MarkExpired's FinalizeStaged
// succeeded, with the claim as the payload, so a stale confirmation for
// another claim never releases this sandbox.
func (d *Daemon) awaitArchiveFinalized(ctx context.Context, s *session, res proto.Result) bool {
	subj := proto.SubjArchived(d.cfg.NodeID, s.id)
	if subj == "" || !natsx.ValidID(res.CommandID) {
		if err := d.publishResult(ctx, s.id, res); err != nil {
			d.log.Warn("sandboxd: publish expired", "session", s.id, "error", err)
		}
		return false
	}
	confirm := make(chan *nats.Msg, 1)
	sub, err := d.nc.ChanSubscribe(subj, confirm)
	if err != nil {
		d.log.Warn("sandboxd: archive confirmation subscribe", "session", s.id, "error", err)
		if err := d.publishResult(ctx, s.id, res); err != nil {
			d.log.Warn("sandboxd: publish expired", "session", s.id, "error", err)
		}
		return false
	}
	defer func() { _ = sub.Unsubscribe() }()

	deadline := time.Now().Add(backstopConfirmWindow)
	retry := backstopConfirmRetry
	for {
		if err := d.publishResult(ctx, s.id, res); err != nil {
			d.log.Warn("sandboxd: publish expired", "session", s.id, "error", err)
		}
		wait := min(retry, time.Until(deadline))
		if wait < 0 {
			wait = 0
		}
		timer := time.NewTimer(wait)
		select {
		case m := <-confirm:
			timer.Stop()
			if claim := string(m.Data); natsx.ValidID(claim) && claim == res.CommandID {
				return true
			}
			// A confirmation for another claim is not this expiry's; keep
			// waiting for ours.
		case <-timer.C:
			if !time.Now().Before(deadline) {
				return false
			}
			retry = min(2*retry, backstopConfirmRetryMax)
		case <-ctx.Done():
			return false
		}
	}
}

// heartbeat publishes this node's capacity and load to the sandbox_nodes KV
// bucket and repeats every 10 seconds. The entry expires with the bucket's
// TTL, so a dead node disappears on its own.
func (d *Daemon) heartbeat(ctx context.Context) {
	kv, err := d.js.KeyValue(ctx, natsx.KVSandboxNodes)
	if err != nil {
		d.log.Warn("sandboxd: heartbeat disabled", "error", err)
		return
	}
	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()
	for {
		d.putHeartbeat(ctx, kv)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (d *Daemon) putHeartbeat(ctx context.Context, kv jetstream.KeyValue) {
	type sandboxHeartbeat struct {
		ID           string    `json:"id"`
		LastActivity time.Time `json:"last_activity"`
		ExpiresAt    time.Time `json:"expires_at"`
	}
	d.mu.Lock()
	sandboxes := make([]sandboxHeartbeat, 0, len(d.sessions))
	for _, s := range d.sessions {
		sandboxes = append(sandboxes, sandboxHeartbeat{
			ID:           s.id,
			LastActivity: s.lastActivityAt(),
			ExpiresAt:    s.expiresAt(),
		})
	}
	d.mu.Unlock()
	// Capacity on agentruntime.sandboxes: busy is the sessions this node holds,
	// warm is zero (no pre-started pool yet), failed the starts that failed
	// since the last heartbeat.
	backend := backendName(d.vms)
	gauge := telemetry.Metrics().Sandboxes
	gauge.Record(ctx, telemetry.SandboxBusy, backend, int64(len(sandboxes)))
	gauge.Record(ctx, telemetry.SandboxWarm, backend, 0)
	gauge.Record(ctx, telemetry.SandboxFailed, backend, d.failedStarts.Swap(0))

	b, err := json.Marshal(struct {
		Node      string             `json:"node"`
		Capacity  int                `json:"capacity"`
		Active    int                `json:"active"`
		Sandboxes []sandboxHeartbeat `json:"sandboxes,omitempty"`
	}{Node: d.cfg.NodeID, Capacity: d.cfg.Capacity, Active: d.active(), Sandboxes: sandboxes})
	if err != nil {
		return
	}
	if _, err := kv.Put(ctx, d.cfg.NodeID, b); err != nil && ctx.Err() == nil {
		d.log.Warn("sandboxd: heartbeat", "error", err)
	}
}

// shutdown destroys every VM this node still owns and stops command
// processing. It runs when Run returns, including on cancellation.
func (d *Daemon) shutdown(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		d.jobs.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		d.log.Warn("sandboxd: in-flight commands did not stop")
	}

	d.mu.Lock()
	sessions := make([]*session, 0, len(d.sessions))
	for _, s := range d.sessions {
		sessions = append(sessions, s)
	}
	d.mu.Unlock()
	for _, s := range sessions {
		if s.sub != nil {
			_ = s.sub.Unsubscribe()
		}
		d.destroyVM(ctx, s.vm)
	}
}

func (d *Daemon) destroyVM(ctx context.Context, vm VM) {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := vm.Destroy(dctx); err != nil {
		d.log.Warn("sandboxd: destroy vm", "error", err)
	}
}

func (d *Daemon) session(sid string) *session {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sessions[sid]
}

func (d *Daemon) active() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.sessions)
}

func (d *Daemon) addSession(s *session) {
	d.mu.Lock()
	d.sessions[s.id] = s
	d.mu.Unlock()
}

// forgetSession releases the session's slot and stops its command
// subscription. The VM is destroyed separately, because OpDestroy reports a
// destroy failure in its result.
func (d *Daemon) forgetSession(s *session) {
	d.mu.Lock()
	if d.sessions[s.id] == s {
		delete(d.sessions, s.id)
	}
	d.mu.Unlock()
	// A destroyed session must not leave usable key material in this
	// process: the DEK is zeroized, and the next command for the session
	// finds no session at all. Operations already in flight took their own
	// copy under workspaceKey, so this cannot pull a key out from under one.
	s.mu.Lock()
	s.dek.Destroy()
	s.wrapped = keyring.WrappedDEK{}
	s.mu.Unlock()
	if s.sub != nil {
		_ = s.sub.Unsubscribe()
	}
	select {
	case d.free <- struct{}{}:
	default:
	}
}

// session is one running sandbox and the state that makes its commands
// idempotent.
type session struct {
	id     string
	tenant tenancy.Key
	thread string
	image  string
	vm     VM

	// dek is this thread's plaintext workspace key, and wrapped is the
	// record every object the node writes carries. Both live only in this
	// process's memory for the session's lifetime.
	dek       keyring.DEK
	wrapped   keyring.WrappedDEK
	sub       *nats.Subscription
	ctx       context.Context
	createdAt time.Time

	idleTimeout time.Duration
	maxLifetime time.Duration

	mu sync.Mutex
	// claimID is the command id of the claim the session last answered; a
	// backstop expiry names it, so the session can refuse a late expiry of
	// an earlier sandbox.
	claimID      string
	lastActivity time.Time
	expiring     bool
	results      map[string]proto.Result
	running      map[string]bool
}

// workspaceKey returns the claim, a copy of the session's workspace DEK and its
// wrapped record from one locked snapshot. The key copy is separate material:
// zeroizing the session's key does not disturb an operation already in flight.
func (s *session) workspaceKey() (keyring.DEK, keyring.WrappedDEK, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dek.IsZero() {
		return keyring.DEK{}, keyring.WrappedDEK{}, "", natsx.ErrNoWorkspaceKey
	}
	dek, err := keyring.DEKFrom(s.dek.Bytes())
	if err != nil {
		return keyring.DEK{}, keyring.WrappedDEK{}, "", err
	}
	return dek, s.wrapped, s.claimID, nil
}

// activity records that the sandbox just did something: a command arrived or
// an output frame was produced.
func (s *session) activity() {
	s.mu.Lock()
	s.lastActivity = time.Now()
	s.mu.Unlock()
}

// lastActivityAt reads the last activity instant.
func (s *session) lastActivityAt() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastActivity
}

// expiresAt is the earliest instant the backstop would act: the idle deadline
// plus grace, or the maximum lifetime plus grace.
func (s *session) expiresAt() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return minTime(
		s.lastActivity.Add(s.idleTimeout+backstopGrace),
		s.createdAt.Add(s.maxLifetime+backstopGrace),
	)
}

// shouldExpire reports whether either deadline has passed.
func (s *session) shouldExpire(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return now.After(s.lastActivity.Add(s.idleTimeout+backstopGrace)) ||
		now.After(s.createdAt.Add(s.maxLifetime+backstopGrace))
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// streamCap accumulates one output stream up to proto.MaxStreamBytes and
// remembers how much was seen, so truncation is detectable without keeping the
// excess.
type streamCap struct {
	buf   []byte
	total int
}

func (c *streamCap) add(s string) {
	c.total += len(s)
	room := proto.MaxStreamBytes - len(c.buf)
	if room <= 0 {
		return
	}
	if len(s) < room {
		room = len(s)
	}
	c.buf = append(c.buf, s[:room]...)
}

func (c *streamCap) truncated() bool { return c.total > len(c.buf) }

// validateCreate rejects a message that could address another node's subject,
// escape the workspace or name an object-store key with traversal segments.
// Such a message is terminated rather than retried: no redelivery can fix it.
func validateCreate(cm proto.CreateMsg) error {
	// The tenant key arrives from NATS, so it is parsed rather than trusted:
	// a message that is not a well-formed key must never become a bucket.
	if _, err := tenancy.ParseKey(cm.TenantKey.String()); err != nil {
		return fmt.Errorf("tenant key: %w", err)
	}
	switch {
	case !natsx.ValidID(cm.SessionID):
		return fmt.Errorf("session id: %w", natsx.ErrInvalidID)
	case !natsx.ValidID(cm.Thread):
		return fmt.Errorf("thread: %w", natsx.ErrInvalidID)
	case cm.Image != "" && !natsx.ValidID(cm.Image):
		// An empty image means the backend's default; a set one names a
		// root filesystem, so it must not be able to name a path elsewhere.
		return fmt.Errorf("image: %w", natsx.ErrInvalidID)
	case cm.V != proto.ProtocolVersion:
		return errors.New("unsupported protocol version")
	case !natsx.ValidID(cm.CommandID):
		return fmt.Errorf("command id: %w", natsx.ErrInvalidID)
	}
	// The thread's workspace key is not optional: without it the node could
	// neither stage the session's files nor archive them.
	if cm.WorkspaceKey == nil {
		return natsx.ErrNoWorkspaceKey
	}
	dek, ok := cm.WorkspaceKey.DEK()
	wrapped, okWrapped := cm.WorkspaceKey.Wrapped()
	if !ok || !okWrapped {
		return natsx.ErrNoWorkspaceKey
	}
	if err := natsx.ValidateThreadKey(cm.TenantKey, cm.Thread, dek, wrapped); err != nil {
		return err
	}
	for _, f := range cm.Files {
		if !validObjectKey(f.ObjectKey) {
			return errors.New("invalid object key")
		}
		if f.Unpack {
			// An archive is restored into the root; it has no file path.
			continue
		}
		name, err := cleanWorkspacePath(f.Path)
		if err != nil || name == "" {
			return errInvalidPath
		}
	}
	return nil
}

// validateCommand rejects a command whose JobID could not be a NATS message ID
// or object key, whose session does not match its subject, or whose operation
// is unknown.
func validateCommand(cmd proto.Command, sid, thread string) error {
	if cmd.V != proto.ProtocolVersion {
		return errors.New("unsupported protocol version")
	}
	// A command whose result could not name it is refused before anything
	// runs: the session would refuse its result anyway.
	if !natsx.ValidID(cmd.CommandID) {
		return fmt.Errorf("command id: %w", natsx.ErrInvalidID)
	}
	if !natsx.ValidID(cmd.JobID) {
		return fmt.Errorf("job id: %w", natsx.ErrInvalidID)
	}
	if cmd.SessionID != sid {
		return errors.New("session mismatch")
	}
	if cmd.Thread != "" && !natsx.ValidID(cmd.Thread) {
		return fmt.Errorf("thread: %w", natsx.ErrInvalidID)
	}
	if cmd.Thread != "" && cmd.Thread != thread {
		return errors.New("thread mismatch")
	}
	if cmd.RunID != "" && !natsx.ValidID(cmd.RunID) {
		return fmt.Errorf("run id: %w", natsx.ErrInvalidID)
	}
	switch cmd.Op {
	case proto.OpExec:
		if cmd.Exec == nil {
			return errors.New("missing exec request")
		}
	case proto.OpWriteFile, proto.OpReadFile:
		name, err := cleanWorkspacePath(cmd.Path)
		if err != nil || name == "" {
			return errInvalidPath
		}
	case proto.OpExport:
		// The export key carries both IDs, so neither may be empty here.
		if !natsx.ValidID(cmd.Thread) || !natsx.ValidID(cmd.RunID) {
			return errors.New("export needs a thread and a run")
		}
		name, err := cleanWorkspacePath(cmd.Path)
		if err != nil || name == "" {
			return errInvalidPath
		}
	case proto.OpList:
		if _, err := cleanWorkspacePath(cmd.Path); err != nil {
			return err
		}
	case proto.OpArchive:
		if !natsx.ValidID(cmd.Thread) {
			return errors.New("archive needs a thread")
		}
	case proto.OpInterrupt, proto.OpDestroy:
	default:
		return errors.New("unknown operation")
	}
	return nil
}

// cleanWorkspacePath maps a command path onto a clean path relative to the
// workspace root. A leading /workspace/ is allowed because envd accepts it, and
// the root itself becomes "". Everything else that is absolute, climbs out, or
// is not a clean slash path is refused. envd refuses the same paths; checking
// here keeps a traversal out of an object-store key and out of the retry loop.
func cleanWorkspacePath(p string) (string, error) {
	switch p {
	case "/workspace", "/workspace/":
		return "", nil
	}
	p = strings.TrimPrefix(p, "/workspace/")
	if strings.HasPrefix(p, "/") {
		return "", errInvalidPath
	}
	if p == "" {
		return "", nil
	}
	clean := path.Clean(p)
	if clean == "." {
		return "", nil
	}
	if clean == ".." || strings.HasPrefix(clean, "../") || !fs.ValidPath(clean) {
		return "", errInvalidPath
	}
	return clean, nil
}

// validObjectKey refuses an object key that is absolute or contains empty,
// "." or ".." segments.
func validObjectKey(k string) bool {
	if k == "" || strings.HasPrefix(k, "/") {
		return false
	}
	for _, part := range strings.Split(k, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// operationError is the generic error a result carries. It never includes the
// path or the underlying message: results are shown to the model, and a
// refusal that explains which check failed is a dimension to search along.
func operationError(op string, err error) string {
	if errors.Is(err, envd.ErrPathEscape) {
		return "sandboxd: path not allowed"
	}
	return "sandboxd: " + op + " failed"
}
