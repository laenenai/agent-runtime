// Command sandboxd-lab is the synthetic test driver for the sandboxd KVM lab.
// It is deliberately separate from sandboxd: measurements and destructive
// fault injection never become production daemon behaviour.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/keyring/keymanager/local"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/node"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

const (
	defaultNodeID = "dev-1"
	// Stop well below the brief's 2 GiB safety ceiling. Killing the experiment
	// VM at this point prevents sandboxd's truncated-output object-store upload.
	maxSpoolBytes = int64(1 << 30)
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("sandboxd lab driver", "error", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: sandboxd-lab provision|ready|conformance|cold-start|promise1|promise9|f1")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch args[0] {
	case "provision":
		ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		lab, err := connectLab(ctx)
		if err != nil {
			return err
		}
		defer lab.close()
		return provisionLab(ctx, lab)
	case "ready":
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		return checkReadiness(ctx)
	case "conformance":
		ctx, cancel := context.WithTimeout(ctx, 14*time.Minute)
		defer cancel()
		return runConformance(ctx, os.Stdout)
	case "cold-start":
		ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
		defer cancel()
		return coldStart(ctx)
	case "promise1":
		ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
		defer cancel()
		return promise1(ctx)
	case "promise9":
		ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		return promise9(ctx)
	case "f1":
		ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		return spoolBaseline(ctx)
	default:
		return fmt.Errorf("unknown lab mode %q", args[0])
	}
}

type lab struct {
	nc      *nats.Conn
	js      jetstream.JetStream
	km      *local.KeyManager
	tenant  tenancy.Key
	nodeID  string
	natsURL string
}

func provisionLab(ctx context.Context, l *lab) error {
	nc, err := natsx.ConnectKeys(natsx.Options{
		URL: l.natsURL, Name: "sandboxd-lab-keys", CAFile: os.Getenv("NATS_CA"),
		User: os.Getenv("KEYS_NATS_USER"), Password: os.Getenv("KEYS_NATS_PASSWORD"),
		CredsFile: os.Getenv("KEYS_NATS_CREDS"),
	})
	if err != nil {
		return fmt.Errorf("sandboxd lab: KEYS connection: %w", err)
	}
	defer nc.Close()
	keys, err := jetstream.New(nc)
	if err != nil {
		return fmt.Errorf("sandboxd lab: KEYS jetstream: %w", err)
	}
	return natsx.EnsureStreams(ctx, natsx.RouteAccounts(l.js, keys), 1)
}

func connectLab(ctx context.Context) (*lab, error) {
	nodeID := os.Getenv("LAB_NODE_ID")
	if nodeID == "" {
		nodeID = defaultNodeID
	}
	if !natsx.ValidID(nodeID) {
		return nil, fmt.Errorf("lab node id: %w", natsx.ErrInvalidID)
	}
	url := os.Getenv("NATS_URL")
	if url == "" {
		url = "tls://nats.sandboxd-lab.svc:4222"
	}
	nc, err := natsx.Connect(natsx.Options{
		URL: url, Name: "sandboxd-lab", CAFile: os.Getenv("NATS_CA"),
		User: os.Getenv("NATS_USER"), Password: os.Getenv("NATS_PASSWORD"),
	})
	if err != nil {
		return nil, fmt.Errorf("sandboxd lab: %w", err)
	}
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("sandboxd lab: jetstream: %w", err)
	}
	// This key protects synthetic objects only. The driver never logs it and
	// never mounts or derives it from a deployment key.
	km, err := local.Open(ctx, local.Config{
		RootKey: []byte("sandboxd-lab-synthetic-root-key-01"),
		Store:   local.NewMemKEKStore(),
	})
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("sandboxd lab: synthetic workspace keys: %w", err)
	}
	return &lab{nc: nc, js: js, km: km, tenant: tenancy.KeyFor("https://lab.invalid", "synthetic"), nodeID: nodeID, natsURL: url}, nil
}

func (l *lab) close() {
	_ = l.km.Close()
	l.nc.Close()
}

func checkReadiness(ctx context.Context) error {
	lab, err := connectLab(ctx)
	if err != nil {
		return err
	}
	defer lab.close()
	kv, err := lab.js.KeyValue(ctx, natsx.KVSandboxNodes)
	if err != nil {
		return fmt.Errorf("readiness: heartbeat bucket: %w", err)
	}
	entry, err := kv.Get(ctx, lab.nodeID)
	if err != nil {
		return fmt.Errorf("readiness: no heartbeat for %s: %w", lab.nodeID, err)
	}
	age := time.Since(entry.Created())
	if age < 0 || age > 25*time.Second {
		return fmt.Errorf("readiness: heartbeat age %s exceeds 25s", age.Round(time.Millisecond))
	}
	return emit(map[string]any{"test": "readiness", "node": lab.nodeID, "heartbeat_age_ms": age.Milliseconds()})
}

type labSession struct {
	lab      *lab
	id       string
	thread   string
	key      *proto.ThreadKey
	results  *nats.Subscription
	job      int
	detached bool
}

func (l *lab) startSession(ctx context.Context, prefix string) (*labSession, error) {
	if !natsx.ValidID(prefix) {
		return nil, fmt.Errorf("session prefix: %w", natsx.ErrInvalidID)
	}
	sid, err := randomID(prefix)
	if err != nil {
		return nil, err
	}
	thread, err := randomID("thread")
	if err != nil {
		return nil, err
	}
	sub, err := l.nc.SubscribeSync(proto.SubjResult(l.nodeID, sid))
	if err != nil {
		return nil, fmt.Errorf("subscribe result: %w", err)
	}
	s := &labSession{lab: l, id: sid, thread: thread, results: sub}
	cleanup := func() { _ = sub.Unsubscribe() }
	if err := l.nc.Flush(); err != nil {
		cleanup()
		return nil, fmt.Errorf("flush result subscription: %w", err)
	}
	store, err := natsx.WorkspaceBucket(ctx, l.js, l.tenant, l.km)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("synthetic workspace: %w", err)
	}
	dek, wrapped, err := store.ThreadKey(ctx, thread)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("synthetic thread key: %w", err)
	}
	s.key = proto.NewThreadKey(dek, wrapped)
	claim, err := randomID("claim")
	if err != nil {
		_ = s.close()
		return nil, err
	}
	body, err := proto.EncodeCreateMsg(proto.CreateMsg{
		V: proto.ProtocolVersion, SessionID: sid, TenantKey: l.tenant,
		Thread: thread, Image: "base", CommandID: claim,
		IdleTimeout: 10 * time.Minute, MaxLifetime: time.Hour,
		WorkspaceKey: s.key,
	})
	if err != nil {
		_ = s.close()
		return nil, fmt.Errorf("encode create: %w", err)
	}
	abort := func() {
		// Once create is published, the daemon may finish the assignment even
		// after this caller stops waiting. Remove that VM before unsubscribing.
		killFirecracker(sid)
		_ = removeJails(sid)
		_ = s.close()
	}
	if _, err := l.js.Publish(ctx, proto.SubjCreate, body, jetstream.WithMsgID(sid)); err != nil {
		abort()
		return nil, fmt.Errorf("publish create: %w", err)
	}
	res, err := s.await(ctx, "", proto.ResultAssigned)
	if err != nil {
		abort()
		return nil, fmt.Errorf("await assignment: %w", err)
	}
	if res.NodeID != l.nodeID || res.SessionID != sid {
		abort()
		return nil, errors.New("assignment did not match the lab node and session")
	}
	return s, nil
}

func (s *labSession) close() error {
	if s.key != nil {
		dek, _ := s.key.DEK()
		dek.Destroy()
	}
	if s.results != nil {
		return s.results.Unsubscribe()
	}
	return nil
}

func (s *labSession) beginCommand(ctx context.Context, op proto.Op, exec *proto.ExecRequest) (proto.Command, error) {
	s.job++
	jobID := "job" + strconv.Itoa(s.job)
	commandID := s.id + "c" + strconv.Itoa(s.job)
	cmd := proto.Command{
		V: proto.ProtocolVersion, JobID: jobID, SessionID: s.id,
		Thread: s.thread, CommandID: commandID, Op: op, Exec: exec,
		WorkspaceKey: s.key,
	}
	body, err := proto.EncodeCommand(cmd)
	if err != nil {
		return cmd, fmt.Errorf("encode command: %w", err)
	}
	reply, err := s.lab.nc.RequestWithContext(ctx, proto.SubjCmd(s.lab.nodeID, s.id), body)
	if err != nil {
		return cmd, fmt.Errorf("command request: %w", err)
	}
	var ack proto.Ack
	if err := json.Unmarshal(reply.Data, &ack); err != nil {
		return cmd, fmt.Errorf("decode command acknowledgement: %w", err)
	}
	if !ack.Accepted {
		return cmd, fmt.Errorf("command refused: %s", ack.Error)
	}
	return cmd, nil
}

func (s *labSession) command(ctx context.Context, op proto.Op, exec *proto.ExecRequest) (proto.Result, error) {
	cmd, err := s.beginCommand(ctx, op, exec)
	if err != nil {
		return proto.Result{}, err
	}
	return s.await(ctx, cmd.JobID, proto.ResultCommand)
}

func (s *labSession) await(ctx context.Context, jobID string, kind proto.ResultKind) (proto.Result, error) {
	for {
		msg, err := s.results.NextMsgWithContext(ctx)
		if err != nil {
			return proto.Result{}, fmt.Errorf("next result: %w", err)
		}
		var res proto.Result
		if err := json.Unmarshal(msg.Data, &res); err != nil {
			continue
		}
		if res.Kind == kind && res.SessionID == s.id && (jobID == "" || res.JobID == jobID) {
			return res, nil
		}
	}
}

func (s *labSession) destroy(ctx context.Context) error {
	_, err := s.command(ctx, proto.OpDestroy, nil)
	return err
}

func (s *labSession) cleanup(ctx context.Context) {
	if !s.detached {
		// Destruction must finish even when the experiment's observing context
		// timed out, but it still has a hard 30 second ceiling.
		destroyContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		_ = s.destroy(destroyContext)
		cancel()
	}
	killFirecracker(s.id)
	if err := removeJails(s.id); err != nil {
		slog.Warn("lab jail cleanup", "error", err)
	}
	_ = s.close()
}

func randomID(prefix string) (string, error) {
	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("random lab id: %w", err)
	}
	return prefix + hex.EncodeToString(raw[:]), nil
}

var nodeTestBinary = "/usr/local/bin/node.test"

// These are the fixed session IDs used by firecracker_linux_test.go and the
// nodetest suite. The supervisor sweeps only these synthetic IDs after every
// exit, including SIGTERM and its own deadline.
var conformanceSessionIDs = []string{
	"exec-bash", "python-state", "files", "escape", "destroy", "share-a",
	"share-b", "network", "rootfs", "doc-tools", "fc1", "fc2",
}

func cleanupConformanceSession(sid string) {
	killFirecracker(sid)
	_ = removeJails(sid)
}

func runConformance(ctx context.Context, output io.Writer) error {
	for _, sid := range conformanceSessionIDs {
		defer cleanupConformanceSession(sid)
	}
	// The immutable test binary and its assertions are unchanged. This wrapper
	// only supplies a signal-aware parent and bounded cleanup.
	cmd := exec.CommandContext(ctx, nodeTestBinary,
		"-test.v", "-test.count=1", "-test.timeout=14m", "-test.run=TestFirecracker")
	cmd.WaitDelay = 5 * time.Second
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("run unchanged Firecracker tests: %w", err)
	}
	return nil
}

func destroyColdStartVM(ctx context.Context, vm node.VM, sid string) error {
	destroyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := vm.Destroy(destroyCtx); err != nil {
		killFirecracker(sid)
		_ = removeJails(sid)
		return fmt.Errorf("destroy VM: %w", err)
	}
	// Firecracker Destroy currently snapshots but can leave its jail behind.
	// That product behaviour is measured by the conformance suite; the lab must
	// nevertheless remove its own synthetic jail after every timing sample.
	if err := removeJails(sid); err != nil {
		return fmt.Errorf("remove cold-start jail: %w", err)
	}
	return nil
}

func runColdStartSample(
	ctx context.Context,
	vms node.VMManager,
	sid string,
	sample int,
	emitSample func(any) error,
) (elapsed time.Duration, resultErr error) {
	startCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	begin := time.Now()
	vm, err := vms.Start(startCtx, node.VMSpec{SessionID: sid, Tenant: "synthetic", Image: "base"})
	elapsed = time.Since(begin)
	cancel()
	if err != nil {
		killFirecracker(sid)
		_ = removeJails(sid)
		return elapsed, fmt.Errorf("cold start sample %d: %w", sample, err)
	}
	defer func() {
		if err := destroyColdStartVM(context.WithoutCancel(ctx), vm, sid); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("destroy cold start sample %d: %w", sample, err))
		}
	}()
	return elapsed, emitSample(map[string]any{
		"test": "cold-start", "sample": sample, "milliseconds": elapsed.Milliseconds(),
	})
}

func coldStart(ctx context.Context) error {
	vms, _, err := firecrackerConfig()
	if err != nil {
		return err
	}
	samples := make([]time.Duration, 0, 30)
	for i := 1; i <= 30; i++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("cold start cancelled after %d samples: %w", len(samples), err)
		}
		sid, err := randomID("cold")
		if err != nil {
			return err
		}
		elapsed, err := runColdStartSample(ctx, vms, sid, i, emit)
		if err != nil {
			return err
		}
		samples = append(samples, elapsed)
	}
	p50, p99 := percentile(samples, 0.50), percentile(samples, 0.99)
	return emit(map[string]any{
		"test": "cold-start-summary", "samples": len(samples),
		"p50_ms": p50.Milliseconds(), "p99_ms": p99.Milliseconds(),
		"p50_target_ms": 1500, "p99_target_ms": 4000,
		"p50_target_met": p50 <= 1500*time.Millisecond, "p99_target_met": p99 <= 4*time.Second,
	})
}

func firecrackerConfig() (node.VMManager, node.FirecrackerConfig, error) {
	cfg := node.FirecrackerConfig{
		FirecrackerBin: os.Getenv("FC_FIRECRACKER"), JailerBin: os.Getenv("FC_JAILER"),
		KernelPath: os.Getenv("FC_KERNEL"), ImagesDir: os.Getenv("FC_IMAGES_DIR"),
		ChrootBase: os.Getenv("FC_CHROOT_BASE"), UID: 65534, GID: 65534,
	}
	for _, value := range []string{cfg.FirecrackerBin, cfg.JailerBin, cfg.KernelPath, cfg.ImagesDir, cfg.ChrootBase} {
		if !filepath.IsAbs(value) {
			return nil, cfg, errors.New("lab Firecracker paths must be absolute and set")
		}
	}
	vms, err := node.NewFirecrackerManager(cfg)
	if err != nil {
		return nil, cfg, fmt.Errorf("lab Firecracker manager: %w", err)
	}
	return vms, cfg, nil
}

func promise1(ctx context.Context) error {
	lab, err := connectLab(ctx)
	if err != nil {
		return err
	}
	defer lab.close()
	a, err := lab.startSession(ctx, "p1a")
	if err != nil {
		return err
	}
	defer a.cleanup(ctx)
	b, err := lab.startSession(ctx, "p1b")
	if err != nil {
		return err
	}
	defer b.cleanup(ctx)

	pids, err := daemonPIDs(lab.nodeID)
	if err != nil {
		return err
	}
	if len(pids) != 1 {
		return fmt.Errorf("expected one sandboxd process, found %d", len(pids))
	}
	if err := killPIDs(pids); err != nil {
		return fmt.Errorf("kill -9 sandboxd: %w", err)
	}
	a.detached, b.detached = true, true
	time.Sleep(2 * time.Second)
	orphans := len(firecrackerPIDs(a.id)) + len(firecrackerPIDs(b.id))
	jails := countJails(a.id) + countJails(b.id)
	return emit(map[string]any{
		"test": "promise1", "vms_running_before_kill": 2,
		"orphan_firecracker_processes": orphans, "leftover_jails": jails,
		"expected_failure": "orphan processes and jails remain without reconciliation",
	})
}

func promise9(ctx context.Context) error {
	lab, err := connectLab(ctx)
	if err != nil {
		return err
	}
	defer lab.close()
	s, err := lab.startSession(ctx, "p9")
	if err != nil {
		return err
	}
	defer s.cleanup(ctx)
	if err := waitHeartbeatContains(ctx, lab, s.id, true); err != nil {
		return err
	}
	pids := firecrackerPIDs(s.id)
	if len(pids) != 1 {
		return fmt.Errorf("expected one Firecracker process before VM kill, found %d", len(pids))
	}
	start := time.Now()
	if err := killPIDs(pids); err != nil {
		return fmt.Errorf("kill VM Firecracker process: %w", err)
	}
	const observation = 20 * time.Second
	time.Sleep(observation)
	contains, err := heartbeatContains(ctx, lab, s.id)
	if err != nil {
		return err
	}
	commandCTX, cancel := context.WithTimeout(ctx, 12*time.Second)
	res, commandErr := s.command(commandCTX, proto.OpExec, &proto.ExecRequest{Lang: "bash", Code: "printf alive", TimeoutSec: 2})
	cancel()
	return emit(map[string]any{
		"test": "promise9", "observation_seconds": int(observation.Seconds()),
		"observed_ms": time.Since(start).Milliseconds(), "noticed": !contains,
		"session_still_in_heartbeat": contains, "command_error": res.Error,
		"command_wait_error": errorText(commandErr),
		"expected_failure":   "no VM exit watcher; the dead VM retains its session slot",
	})
}

type f1Outcome struct {
	CommandError          string
	CommandWaitError      string
	FullOutputKeyReturned bool
	OutputObjectCleanup   string
}

func newF1Outcome(res proto.Result, waitErr, cleanupErr error) f1Outcome {
	return f1Outcome{
		CommandError:          res.Error,
		CommandWaitError:      errorText(waitErr),
		FullOutputKeyReturned: res.FullOutputKey != "",
		OutputObjectCleanup:   errorText(cleanupErr),
	}
}

func runF1Observation(
	ctx context.Context,
	ticks <-chan time.Time,
	deadline <-chan time.Time,
	observe func() (int64, error),
	stopWriter func() error,
) (spoolSample, string, error) {
	var sample spoolSample
	reason := "60s deadline"
	var observationErr error
loop:
	for {
		select {
		case <-ctx.Done():
			reason = "driver context"
			break loop
		case <-deadline:
			break loop
		case <-ticks:
			bytes, err := observe()
			if err != nil {
				observationErr = fmt.Errorf("observe output spool: %w", err)
				break loop
			}
			sample.observe(bytes, time.Now())
			if sample.bytes >= maxSpoolBytes {
				reason = "1 GiB conservative stop"
				break loop
			}
		}
	}

	// Stop the producer before returning to any later cleanup, including when
	// observing the spool failed. A deferred session destroy may wait 30 seconds.
	if err := stopWriter(); err != nil {
		return sample, reason, errors.Join(observationErr, fmt.Errorf("stop experiment VM: %w", err))
	}
	return sample, reason, observationErr
}

func runF1WithCleanup(stopWriter func(), remoteCleanup func(), experiment func() error) error {
	defer remoteCleanup()
	defer stopWriter()
	return experiment()
}

func spoolBaseline(ctx context.Context) error {
	lab, err := connectLab(ctx)
	if err != nil {
		return err
	}
	defer lab.close()
	s, err := lab.startSession(ctx, "f1")
	if err != nil {
		return err
	}
	return runF1WithCleanup(
		func() { killFirecracker(s.id) },
		func() { s.cleanup(ctx) },
		func() error { return f1Experiment(ctx, lab, s) },
	)
}

func f1Experiment(ctx context.Context, lab *lab, s *labSession) error {
	if err := clearSpoolMarkers(); err != nil {
		return err
	}
	start := time.Now()
	cmd, err := s.beginCommand(ctx, proto.OpExec, &proto.ExecRequest{
		// The observer always stops this producer first; the guest timeout must
		// not win and trigger the full-output upload before the VM is killed.
		Lang: "bash", Code: "while :; do head -c 4096 /dev/zero | tr '\\0' x; done", TimeoutSec: 120,
	})
	if err != nil {
		return err
	}
	deadline := time.NewTimer(60 * time.Second)
	ticker := time.NewTicker(200 * time.Millisecond)
	defer deadline.Stop()
	defer ticker.Stop()
	sample, reason, err := runF1Observation(ctx, ticker.C, deadline.C, currentSpoolBytes, func() error {
		// Killing only this experiment's VM makes Exec fail before sandboxd can
		// upload a truncated spool to the tenant object store.
		pids := firecrackerPIDs(s.id)
		if len(pids) != 1 {
			return fmt.Errorf("expected one experiment Firecracker before stop, found %d", len(pids))
		}
		return killPIDs(pids)
	})
	if err != nil {
		return err
	}
	waitCTX, waitCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	res, waitErr := s.await(waitCTX, cmd.JobID, proto.ResultCommand)
	waitCancel()
	outputKey := "outputs/" + s.id + "/" + cmd.JobID + ".log"
	cleanupCTX, cleanupCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	store, storeErr := natsx.WorkspaceBucket(cleanupCTX, lab.js, lab.tenant, lab.km)
	var outputCleanupErr error
	if storeErr != nil {
		outputCleanupErr = storeErr
	} else {
		// Delete is idempotent and covers both a returned FullOutputKey and a
		// store which completed just before its result publication was lost.
		outputCleanupErr = store.Delete(cleanupCTX, lab.tenant, s.thread, outputKey)
	}
	cleanupCancel()
	if _, err := currentSpoolBytes(); err != nil {
		return fmt.Errorf("final output spool observation: %w", err)
	}
	seconds := sample.at.Sub(start).Seconds()
	if seconds <= 0 {
		return errors.New("spool measurement produced no timestamped sample")
	}
	outcome := newF1Outcome(res, waitErr, outputCleanupErr)
	if err := emit(map[string]any{
		"test": "promise2-f1", "seconds": seconds, "stop_reason": reason,
		"peak_spool_bytes": sample.bytes, "spool_growth_bytes_per_second": int64(float64(sample.bytes) / seconds),
		"stop_limit_bytes": maxSpoolBytes, "safety_ceiling_bytes": int64(2 << 30),
		"command_error": outcome.CommandError, "command_wait_error": outcome.CommandWaitError,
		"full_output_key_returned": outcome.FullOutputKeyReturned,
		"output_object_cleanup":    outcome.OutputObjectCleanup,
		"expected_failure":         "output spool is not capped; write errors are ignored",
	}); err != nil {
		return err
	}
	if outputCleanupErr != nil {
		return fmt.Errorf("remove synthetic full-output object: %w", outputCleanupErr)
	}
	return nil
}

var spoolDir = "/var/lib/sandboxd/tmp"

func clearSpoolMarkers() error {
	entries, err := filepath.Glob(filepath.Join(spoolDir, "sandboxd-output-*.log"))
	if err != nil {
		return fmt.Errorf("spool glob: %w", err)
	}
	if len(entries) != 0 {
		return fmt.Errorf("refusing spool measurement with %d old output spools present", len(entries))
	}
	return nil
}

type spoolSample struct {
	bytes int64
	at    time.Time
}

func (s *spoolSample) observe(bytes int64, at time.Time) {
	if bytes > s.bytes {
		s.bytes = bytes
		s.at = at
	}
}

var statFile = os.Stat

func currentSpoolBytes() (int64, error) {
	entries, err := filepath.Glob(filepath.Join(spoolDir, "sandboxd-output-*.log"))
	if err != nil {
		return 0, fmt.Errorf("spool glob: %w", err)
	}
	sizes := make([]int64, 0, len(entries))
	for _, name := range entries {
		info, err := statFile(name)
		if err != nil {
			return 0, fmt.Errorf("stat spool: %w", err)
		}
		if info.Mode().IsRegular() {
			sizes = append(sizes, info.Size())
		}
	}
	return spoolByteTotal(sizes), nil
}

func spoolByteTotal(sizes []int64) int64 {
	var total int64
	for _, size := range sizes {
		total += size
	}
	return total
}

type heartbeat struct {
	Sandboxes []struct {
		ID string `json:"id"`
	} `json:"sandboxes"`
}

func heartbeatContains(ctx context.Context, lab *lab, sid string) (bool, error) {
	kv, err := lab.js.KeyValue(ctx, natsx.KVSandboxNodes)
	if err != nil {
		return false, fmt.Errorf("heartbeat bucket: %w", err)
	}
	entry, err := kv.Get(ctx, lab.nodeID)
	if err != nil {
		return false, fmt.Errorf("heartbeat get: %w", err)
	}
	var hb heartbeat
	if err := json.Unmarshal(entry.Value(), &hb); err != nil {
		return false, fmt.Errorf("heartbeat decode: %w", err)
	}
	for _, sandbox := range hb.Sandboxes {
		if sandbox.ID == sid {
			return true, nil
		}
	}
	return false, nil
}

func waitHeartbeatContains(ctx context.Context, lab *lab, sid string, want bool) error {
	for {
		got, err := heartbeatContains(ctx, lab, sid)
		if err != nil {
			return err
		}
		if got == want {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("heartbeat never reached active=%t: %w", want, ctx.Err())
		case <-time.After(time.Second):
		}
	}
}

type process struct {
	pid  int
	comm string
	args []string
}

func processes() ([]process, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("read host processes: %w", err)
	}
	var found []process
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		root := filepath.Join("/proc", entry.Name())
		// #nosec G304 -- root is /proc plus a directory name already parsed as an integer PID.
		commRaw, err := os.ReadFile(filepath.Join(root, "comm"))
		if err != nil {
			continue
		}
		// #nosec G304 -- root is /proc plus a directory name already parsed as an integer PID.
		argRaw, err := os.ReadFile(filepath.Join(root, "cmdline"))
		if err != nil {
			continue
		}
		parts := strings.Split(string(argRaw), "\x00")
		args := make([]string, 0, len(parts))
		for _, part := range parts {
			if part != "" {
				args = append(args, part)
			}
		}
		found = append(found, process{pid: pid, comm: strings.TrimSpace(string(commRaw)), args: args})
	}
	return found, nil
}

func daemonPIDs(nodeID string) ([]int, error) {
	all, err := processes()
	if err != nil {
		return nil, err
	}
	var pids []int
	for _, p := range all {
		if p.comm != "sandboxd" || !hasNodeID(p.args, nodeID) {
			continue
		}
		pids = append(pids, p.pid)
	}
	return pids, nil
}

func hasNodeID(args []string, nodeID string) bool {
	for i, arg := range args {
		if arg == "--node-id="+nodeID || (arg == "--node-id" && i+1 < len(args) && args[i+1] == nodeID) {
			return true
		}
	}
	return false
}

func firecrackerPIDs(sid string) []int {
	if !natsx.ValidID(sid) {
		return nil
	}
	all, err := processes()
	if err != nil {
		return nil
	}
	var pids []int
	for _, p := range all {
		if p.comm == "firecracker" && hasArg(p.args, sid) {
			pids = append(pids, p.pid)
		}
	}
	return pids
}

func hasArg(args []string, want string) bool {
	for _, arg := range args {
		if arg == want {
			return true
		}
	}
	return false
}

func killPIDs(pids []int) error {
	var errs []error
	for _, pid := range pids {
		p, err := os.FindProcess(pid)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := p.Signal(syscall.SIGKILL); err != nil && !errors.Is(err, os.ErrProcessDone) {
			errs = append(errs, err)
		}
	}
	if len(errs) != 0 {
		return fmt.Errorf("signal lab processes: %w", errors.Join(errs...))
	}
	return nil
}

func killFirecracker(sid string) {
	_ = killPIDs(firecrackerPIDs(sid))
}

func removeJails(sid string) error {
	if !natsx.ValidID(sid) {
		return natsx.ErrInvalidID
	}
	base := os.Getenv("FC_CHROOT_BASE")
	if base == "" {
		base = "/var/lib/sandboxd/jails"
	}
	if !filepath.IsAbs(base) {
		return errors.New("jail base is not absolute")
	}
	binary := filepath.Base(os.Getenv("FC_FIRECRACKER"))
	if binary == "." || binary == string(filepath.Separator) || binary == "" {
		binary = "firecracker"
	}
	// #nosec G703 -- sid passed natsx.ValidID, base is absolute, and binary is one filepath.Base element.
	return os.RemoveAll(filepath.Join(base, binary, sid))
}

func countJails(sid string) int {
	if !natsx.ValidID(sid) {
		return 0
	}
	base := os.Getenv("FC_CHROOT_BASE")
	if base == "" {
		base = "/var/lib/sandboxd/jails"
	}
	root := filepath.Join(base, "firecracker", sid, "root")
	// #nosec G703 -- sid passed natsx.ValidID and the remaining path elements are lab constants.
	if _, err := os.Stat(root); err == nil {
		return 1
	} else if !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("jail stat", "error", err)
	}
	return 0
}

func percentile(samples []time.Duration, p float64) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	sorted := append([]time.Duration(nil), samples...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	rank := max(1, int(math.Ceil(p*float64(len(sorted)))))
	return sorted[rank-1]
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func emit(value any) error {
	if err := json.NewEncoder(os.Stdout).Encode(value); err != nil {
		return fmt.Errorf("write lab result: %w", err)
	}
	return nil
}
