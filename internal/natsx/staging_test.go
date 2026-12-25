package natsx_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestFinalizeStagedObject exercises the write-once boundary: a node leaves
// only chunks, and the runtime authenticates those chunks before publishing
// either their object metadata or the current pointer. A bad digest is removed
// by the runtime and is never visible as an object.
func TestStagingBucketLifetime(t *testing.T) {
	t.Setenv("STAGING_BUCKET_MAX_BYTES", "")
	limit, err := natsx.StagingBucketMaxBytesFromEnv()
	if err != nil || limit != 4<<30 {
		t.Fatalf("default staging bucket max bytes = %d, %v; want 4 GiB", limit, err)
	}
	t.Setenv("STAGING_BUCKET_MAX_BYTES", "8192")
	limit, err = natsx.StagingBucketMaxBytesFromEnv()
	if err != nil || limit != 8192 {
		t.Fatalf("configured staging bucket max bytes = %d, %v; want 8192", limit, err)
	}
	if natsx.IsWorkspaceBucket("stage-tenantA") || natsx.IsWorkspaceBucket("ws-stage-tenantA") {
		t.Fatal("accepted a reserved stage-prefixed workspace bucket")
	}
	if !natsx.IsStagingBucket("stage-tenantA") || natsx.IsStagingBucket("ws-tenantA") {
		t.Fatal("staging bucket validation did not enforce its exact prefix")
	}
}

func TestFinalizeStagedObject(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	tk := tenancy.KeyFor("https://issuer.test", "t1")
	km := testKeysContext(ctx, t)
	core, err := natsx.WorkspaceBucket(ctx, js, tk, km)
	if err != nil {
		t.Fatal(err)
	}
	dek, wrapped, err := core.ThreadKey(ctx, "th1")
	if err != nil {
		t.Fatal(err)
	}
	base, err := natsx.WorkspaceBucket(ctx, js, tk, nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := base.WithSessionKey("th1", "claim1", dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := js.ObjectStore(ctx, "ws-"+tk.String())
	if err != nil {
		t.Fatal(err)
	}
	stage, err := js.ObjectStore(ctx, "stage-"+tk.String())
	if err != nil {
		t.Fatal(err)
	}
	const name = "outputs/s1/job1.log"
	info, err := node.Put(ctx, tk, "th1", name, strings.NewReader("payload"))
	if err != nil {
		t.Fatalf("node stage: %v", err)
	}
	if info.Staged == nil || info.Staged.Name != name {
		t.Fatalf("staged result = %+v", info.Staged)
	}
	parts := strings.Split(info.Staged.Staging, "/")
	if len(parts) != 3 || parts[0] != "th1" || parts[1] != "claim1" || !natsx.ValidID(parts[2]) {
		t.Fatalf("staging name = %q, want th1/claim1/<nuid>", info.Staged.Staging)
	}
	for _, object := range []string{name, info.Staged.Staging} {
		if _, err := raw.GetInfo(ctx, object); !errors.Is(err, jetstream.ErrObjectNotFound) {
			t.Fatalf("node exposed %s before runtime finalization: %v", object, err)
		}
	}

	underCount := *info.Staged
	underCount.Chunks = 0
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", &underCount); !errors.Is(err, natsx.ErrObjectDigest) {
		t.Fatalf("digest- and size-correct under-reported chunk count = %v, want ErrObjectDigest", err)
	}
	info, err = node.Put(ctx, tk, "th1", name, strings.NewReader("payload"))
	if err != nil {
		t.Fatalf("node restage for zero report: %v", err)
	}
	under := *info.Staged
	under.Chunks = 0
	under.CipherBytes = 0
	under.Digest = "SHA-256=47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU="
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", &under); !errors.Is(err, natsx.ErrObjectDigest) {
		t.Fatalf("under-reported chunk count = %v, want ErrObjectDigest", err)
	}

	info, err = node.Put(ctx, tk, "th1", name, strings.NewReader("payload"))
	if err != nil {
		t.Fatalf("node restage for wrong size: %v", err)
	}
	wrongSize := *info.Staged
	wrongSize.CipherBytes++
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", &wrongSize); !errors.Is(err, natsx.ErrObjectDigest) {
		t.Fatalf("wrong size with unchanged chunks and digest = %v, want ErrObjectDigest", err)
	}

	info, err = node.Put(ctx, tk, "th1", name, strings.NewReader("payload"))
	if err != nil {
		t.Fatalf("node restage for wrong digest: %v", err)
	}
	parts = strings.Split(info.Staged.Staging, "/")
	bad := *info.Staged
	bad.Digest = "SHA-256=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", &bad); !errors.Is(err, natsx.ErrObjectDigest) {
		t.Fatalf("wrong digest finalization = %v, want ErrObjectDigest", err)
	}
	if _, err := raw.Get(ctx, name); !errors.Is(err, jetstream.ErrObjectNotFound) {
		t.Fatalf("wrong digest exposed %s: %v", name, err)
	}
	if _, err := stage.Get(ctx, bad.Staging); !errors.Is(err, jetstream.ErrObjectNotFound) {
		t.Fatalf("wrong digest exposed staged metadata %s: %v", bad.Staging, err)
	}
	stream, err := js.Stream(ctx, "OBJ_stage-"+tk.String())
	if err != nil {
		t.Fatal(err)
	}
	chunkSubject := "$O.stage-" + tk.String() + ".C." + parts[2]
	if _, err := stream.GetLastMsgForSubject(ctx, chunkSubject); !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatalf("wrong-digest chunks remain: %v", err)
	}

	info, err = node.Put(ctx, tk, "th1", name, strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", info.Staged); err != nil {
		t.Fatalf("runtime finalization: %v", err)
	}
	finalID := strings.Split(info.Staged.Staging, "/")[2]
	if _, err := stream.GetLastMsgForSubject(ctx, "$O.stage-"+tk.String()+".C."+finalID); !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatalf("finalized chunks remain in staging: %v", err)
	}
	published, err := raw.GetInfo(ctx, name)
	if err != nil {
		t.Fatalf("read runtime-written object info: %v", err)
	}
	if published.Opts != nil && published.Opts.Link != nil {
		t.Fatal("runtime published a link over staging instead of copying the object")
	}
	rc, err := core.Get(ctx, tk, "th1", name)
	if err != nil {
		t.Fatalf("read finalized pointer: %v", err)
	}
	got, err := io.ReadAll(rc)
	if err == nil {
		err = rc.Close()
	}
	if err != nil || string(got) != "payload" {
		t.Fatalf("finalized object = %q, %v", got, err)
	}
	stat, err := core.Stat(ctx, tk, "th1", name)
	if err != nil || stat.Size != int64(len("payload")) || stat.Name != name {
		t.Fatalf("finalized stat = %+v, %v", stat, err)
	}
	infos, err := core.List(ctx, tk)
	if err != nil {
		t.Fatalf("finalized list: %v", err)
	}
	staging := info.Staged.Staging
	found := false
	for _, listed := range infos {
		if listed.Name == staging {
			t.Fatalf("finalized list exposed immutable body: %+v", infos)
		}
		if listed.Name == name {
			found = true
			if listed.Size != int64(len("payload")) {
				t.Fatalf("finalized list size = %d, want %d", listed.Size, len("payload"))
			}
		}
	}
	if !found {
		t.Fatalf("finalized list omitted current pointer: %+v", infos)
	}

	// A redelivery may disagree with an already-completed side effect. It must
	// not let an invalid duplicate erase the live immutable body.
	duplicate := *info.Staged
	duplicate.Digest = "SHA-256=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", &duplicate); err != nil {
		t.Fatalf("duplicate finalization damaged the live object: %v", err)
	}
	rc, err = core.Get(ctx, tk, "th1", name)
	if err != nil {
		t.Fatalf("read after invalid duplicate: %v", err)
	}
	got, err = io.ReadAll(rc)
	if err == nil {
		err = rc.Close()
	}
	if err != nil || string(got) != "payload" {
		t.Fatalf("object after invalid duplicate = %q, %v", got, err)
	}
	if err := core.Delete(ctx, tk, "th1", name); err != nil {
		t.Fatalf("runtime delete: %v", err)
	}
	if _, err := raw.GetInfo(ctx, name); !errors.Is(err, jetstream.ErrObjectNotFound) {
		t.Fatalf("runtime delete left %s: %v", name, err)
	}
	if _, err := stage.GetInfo(ctx, staging); !errors.Is(err, jetstream.ErrObjectNotFound) {
		t.Fatalf("runtime delete exposed staging metadata %s: %v", staging, err)
	}
}

// TestFinalizeMeasureDefaults pins the measurement's local behavior: with no
// env knobs it measures 100 MiB against the in-process server. Remote mode is
// a two-key opt-in — AR_FINALIZE_MEASURE_REMOTE=1 as well as the URL — so an
// inherited URL can never redirect a normal suite to a foreign server, and
// every knob is validated before any value reaches a bucket byte count.
func TestFinalizeMeasureDefaults(t *testing.T) {
	t.Setenv("AR_FINALIZE_MEASURE_MIB", "")
	t.Setenv("AR_FINALIZE_MEASURE_REMOTE", "")
	t.Setenv("AR_FINALIZE_NATS_URL", "")
	cfg, err := finalizeMeasureFromEnv()
	if err != nil {
		t.Fatalf("default measure config: %v", err)
	}
	if cfg.MiB != 100 || cfg.URL != "" {
		t.Fatalf("default measure config = %+v, want 100 MiB in-process", cfg)
	}
	// A URL on its own, inherited or not, never selects remote mode.
	t.Setenv("AR_FINALIZE_NATS_URL", "nats://measure.example:4222")
	t.Setenv("AR_FINALIZE_NATS_USER", "runtime")
	t.Setenv("AR_FINALIZE_NATS_PASSWORD", "from-env")
	t.Setenv("AR_FINALIZE_NATS_CA", "/etc/measure/ca.pem")
	cfg, err = finalizeMeasureFromEnv()
	if err != nil {
		t.Fatalf("URL without the opt-in: %v", err)
	}
	if cfg != (finalizeMeasureConfig{MiB: 100}) {
		t.Fatalf("URL without the opt-in was not ignored: %+v", cfg)
	}
	// The explicit opt-in turns the same URL into the remote target.
	t.Setenv("AR_FINALIZE_MEASURE_MIB", "500")
	t.Setenv("AR_FINALIZE_MEASURE_REMOTE", "1")
	cfg, err = finalizeMeasureFromEnv()
	if err != nil {
		t.Fatalf("remote measure config: %v", err)
	}
	want := finalizeMeasureConfig{
		MiB: 500, URL: "nats://measure.example:4222",
		User: "runtime", Password: "from-env", CAFile: "/etc/measure/ca.pem",
	}
	if cfg != want {
		t.Fatalf("remote measure config = %+v, want %+v", cfg, want)
	}
	// The opt-in without a URL is a configuration error, never a silent
	// local run.
	t.Setenv("AR_FINALIZE_NATS_URL", "")
	if _, err := finalizeMeasureFromEnv(); err == nil {
		t.Fatal("AR_FINALIZE_MEASURE_REMOTE=1 without AR_FINALIZE_NATS_URL was accepted")
	}
	// Only an explicit 1 opts in; any other value is a misconfiguration.
	for _, raw := range []string{"true", "yes", "0"} {
		t.Setenv("AR_FINALIZE_MEASURE_REMOTE", raw)
		if _, err := finalizeMeasureFromEnv(); err == nil {
			t.Fatalf("AR_FINALIZE_MEASURE_REMOTE=%q accepted", raw)
		}
	}
	t.Setenv("AR_FINALIZE_MEASURE_REMOTE", "")
	t.Setenv("AR_FINALIZE_NATS_USER", "")
	t.Setenv("AR_FINALIZE_NATS_PASSWORD", "")
	t.Setenv("AR_FINALIZE_NATS_CA", "")
	for _, raw := range []string{"0", "-1", "abc", "4097"} {
		t.Setenv("AR_FINALIZE_MEASURE_MIB", raw)
		if _, err := finalizeMeasureFromEnv(); err == nil {
			t.Fatalf("AR_FINALIZE_MEASURE_MIB=%q accepted", raw)
		}
	}
}

// TestFinalizeStagedMeasureRemotePath drives the URL-configured connection
// path end to end at 1 MiB against a live local server, so the in-cluster
// measurement's wiring is exercised in the local suite too. The workspace
// staging registry is deleted first: a measurement NATS that lacks it (the lab
// predating the registry) must end up with it, exactly as the production
// runtime's startup would leave it, not with a refusal. The thread's DEK
// marker is first left behind wrapped under a key manager that is then
// discarded, as an earlier measurement process leaves it: the next
// measurement's own manager cannot unwrap that record, so it must not inherit
// it. The measurement then runs twice over the same server, as consecutive
// measurement Jobs do over one lab NATS, and each run's evidence must show
// the finalized object read back byte-identical through the normal reader.
func TestFinalizeStagedMeasureRemotePath(t *testing.T) {
	nc, js := testenv.NATS(t)
	if err := js.DeleteStream(context.Background(), "KV_"+natsx.KVWorkspaceStaging); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tk := tenancy.KeyFor("https://issuer.test", "t1")
	stale, err := natsx.WorkspaceBucket(ctx, js, tk, testKeys(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := stale.ThreadKey(ctx, "th1"); err != nil {
		t.Fatal(err)
	}
	for run, ev := 1, (finalizeMeasureEvidence{}); run <= 2; run++ {
		ev = runFinalizeMeasure(t, finalizeMeasureConfig{MiB: 1, URL: nc.ConnectedUrl()})
		if !ev.ReadBackSHA256Match || ev.ReadBackBytes != 1<<20 {
			t.Fatalf("run %d read back %d bytes, sha256 match %v; want %d bytes, match",
				run, ev.ReadBackBytes, ev.ReadBackSHA256Match, 1<<20)
		}
	}
	if _, err := js.KeyValue(context.Background(), natsx.KVWorkspaceStaging); err != nil {
		t.Fatalf("measurement left no %s registry: %v", natsx.KVWorkspaceStaging, err)
	}
}

// finalizeMeasureMiBDefault is the local measurement size: large enough to
// dominate fixed costs, small enough for the inner test loop.
const finalizeMeasureMiBDefault = 100

// finalizeMeasureMiBMax bounds the env-selected size. The staged copy and the
// finalized copy are both resident in JetStream at the finalize peak, and the
// lab NATS stores every stream on one PVC, so an accidental huge value must
// be refused rather than fill the server's disk.
const finalizeMeasureMiBMax = 4096

// finalizeMeasureConfig is one measurement run's knobs.
type finalizeMeasureConfig struct {
	MiB      int64
	URL      string
	User     string
	Password string
	CAFile   string
}

// finalizeMeasureFromEnv reads AR_FINALIZE_MEASURE_MIB (default 100) and the
// remote knobs. Remote mode is a two-key opt-in: AR_FINALIZE_MEASURE_REMOTE
// must be exactly 1 and AR_FINALIZE_NATS_URL must be set, with credentials in
// AR_FINALIZE_NATS_USER, AR_FINALIZE_NATS_PASSWORD and the optional
// AR_FINALIZE_NATS_CA. A URL without the opt-in is ignored — an inherited URL
// must never redirect a normal suite to a foreign server — and the opt-in
// without a URL, or with any value but 1, is a configuration error rather
// than a silently different measurement.
func finalizeMeasureFromEnv() (finalizeMeasureConfig, error) {
	cfg := finalizeMeasureConfig{MiB: finalizeMeasureMiBDefault}
	if raw := os.Getenv("AR_FINALIZE_MEASURE_MIB"); raw != "" {
		mib, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return finalizeMeasureConfig{}, fmt.Errorf("AR_FINALIZE_MEASURE_MIB: %w", err)
		}
		if mib <= 0 || mib > finalizeMeasureMiBMax {
			return finalizeMeasureConfig{}, fmt.Errorf("AR_FINALIZE_MEASURE_MIB must be 1..%d MiB", finalizeMeasureMiBMax)
		}
		cfg.MiB = mib
	}
	remote, url := os.Getenv("AR_FINALIZE_MEASURE_REMOTE"), os.Getenv("AR_FINALIZE_NATS_URL")
	if remote != "" && remote != "1" {
		return finalizeMeasureConfig{}, fmt.Errorf("AR_FINALIZE_MEASURE_REMOTE must be 1")
	}
	if remote == "1" && url == "" {
		return finalizeMeasureConfig{}, fmt.Errorf("AR_FINALIZE_MEASURE_REMOTE=1 requires AR_FINALIZE_NATS_URL")
	}
	if remote == "1" {
		cfg.URL = url
		cfg.User = os.Getenv("AR_FINALIZE_NATS_USER")
		cfg.Password = os.Getenv("AR_FINALIZE_NATS_PASSWORD")
		cfg.CAFile = os.Getenv("AR_FINALIZE_NATS_CA")
	}
	return cfg, nil
}

// finalizeMeasureJetStream returns the JetStream context the measurement runs
// against: the in-process server when no URL is configured, else a client
// connection to the configured NATS through the production connect path. The
// remote path never starts a server of its own.
func finalizeMeasureJetStream(t *testing.T, cfg finalizeMeasureConfig) jetstream.JetStream {
	t.Helper()
	if cfg.URL == "" {
		_, js := testenv.NATS(t)
		return js
	}
	nc, err := natsx.Connect(natsx.Options{
		URL: cfg.URL, Name: "finalize-measure", CAFile: cfg.CAFile,
		User: cfg.User, Password: cfg.Password,
	})
	if err != nil {
		t.Fatalf("measurement NATS connect: %v", err)
	}
	t.Cleanup(nc.Close)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatalf("measurement NATS jetstream: %v", err)
	}
	return js
}

// finalizeMeasureStreamInfo returns one stream's byte ceiling and current
// stored bytes.
func finalizeMeasureStreamInfo(ctx context.Context, t *testing.T, js jetstream.JetStream, name string) (maxBytes int64, stateBytes uint64) {
	t.Helper()
	stream, err := js.Stream(ctx, name)
	if err != nil {
		t.Fatalf("open %s: %v", name, err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		t.Fatalf("info %s: %v", name, err)
	}
	return info.Config.MaxBytes, info.State.Bytes
}

// finalizeMeasurePeakRSS returns the process's peak resident set size from
// /proc/self/status, or -1 where the kernel reports none (darwin).
func finalizeMeasurePeakRSS() int64 {
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return -1
	}
	for _, line := range strings.Split(string(raw), "\n") {
		rest, ok := strings.CutPrefix(line, "VmHWM:")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 2 && fields[1] == "kB" {
			kb, err := strconv.ParseInt(fields[0], 10, 64)
			if err != nil {
				return -1
			}
			return kb * 1024
		}
	}
	return -1
}

// finalizeMeasureEvidence is one measurement run's recorded numbers. The ws
// byte counts are stream-wide State.Bytes probes named for the point in the
// run each was taken at — before the run's upload, after the finalize's ws
// Put, and after the run's own delete — so no number can be misread as
// another probe's. The read-back numbers describe the finalized object
// itself, read through the normal reader.
type finalizeMeasureEvidence struct {
	MiB          int64
	Upload       time.Duration
	Finalize     time.Duration
	PeakRSSBytes int64

	StageBytesBefore, StageBytesStaged, StageBytesAfter uint64
	WSBytesBefore, WSBytesAfterPut, WSBytesAfterDelete  uint64

	ReadBackBytes       int64
	ReadBackSHA256Match bool
}

// runFinalizeMeasure stages, finalizes, verifies and cleans up one
// incompressible object, and returns the run's evidence. The payload streams
// from crypto/rand through a SHA-256 while it is generated, so it is never
// held whole, let alone twice; a repeated string would flatter the number.
// After the finalize, the object is read back from ws-* through the normal
// reader and its length and SHA-256 are compared with the payload's — the run
// fails on any mismatch, so a succeeded run proves the finalized object came
// back byte-identical. The stage and ws numbers are stream-wide State.Bytes
// probes taken before the upload, after the Put and after the run's own
// delete.
func runFinalizeMeasure(t *testing.T, cfg finalizeMeasureConfig) finalizeMeasureEvidence {
	t.Helper()
	size := cfg.MiB << 20
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute+time.Duration(cfg.MiB)*time.Second)
	defer cancel()
	js := finalizeMeasureJetStream(t, cfg)
	if cfg.URL != "" {
		// A measurement NATS that predates the staging registry (the lab did)
		// gets the same bucket the runtime's own startup would have ensured,
		// never a private shape.
		if err := natsx.EnsureWorkspaceStaging(ctx, js, 1); err != nil {
			t.Fatalf("ensure %s registry: %v", natsx.KVWorkspaceStaging, err)
		}
	}
	tk := tenancy.KeyFor("https://issuer.test", "t1")
	core, err := natsx.WorkspaceBucket(ctx, js, tk, testKeysContext(ctx, t))
	if err != nil {
		t.Fatal(err)
	}
	// The thread's DEK marker outlives the process that wrote it, but the
	// measurement's test-only key manager holds its KEKs in memory only: a
	// marker left by an earlier measurement process cannot be unwrapped and
	// poisons the next one. Remove any stale marker before minting and the
	// run's own afterwards, so consecutive measurement Jobs over one lab
	// tenant are independent and leave the workspace as they found it.
	dekMarker := "threads/th1/dek"
	if err := core.Delete(ctx, tk, "th1", dekMarker); err != nil {
		t.Fatalf("clear stale %s: %v", dekMarker, err)
	}
	dek, wrapped, err := core.ThreadKey(ctx, "th1")
	if err != nil {
		t.Fatal(err)
	}
	base, err := natsx.WorkspaceBucket(ctx, js, tk, nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := base.WithSessionKey("th1", "claim1", dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	stageStream, wsStream := "OBJ_stage-"+tk.String(), "OBJ_ws-"+tk.String()
	// Check the ceilings before writing anything big: the staged copy and the
	// finalized copy are both resident at the finalize peak, so each stream
	// must allow 2x the payload (an unlimited -1 ceiling always passes). A
	// failed check stops the measurement; the Job can raise
	// WORKSPACE_MAX_BYTES/STAGING_BUCKET_MAX_BYTES instead of shrinking it.
	for _, name := range []string{stageStream, wsStream} {
		maxBytes, _ := finalizeMeasureStreamInfo(ctx, t, js, name)
		if maxBytes != -1 && maxBytes < 2*size {
			t.Fatalf("stream %s max_bytes %d is below 2x%d MiB", name, maxBytes, cfg.MiB)
		}
	}
	_, stageBefore := finalizeMeasureStreamInfo(ctx, t, js, stageStream)
	_, wsBefore := finalizeMeasureStreamInfo(ctx, t, js, wsStream)

	name := fmt.Sprintf("outputs/measure-%dmib", cfg.MiB)
	payloadSHA := sha256.New()
	uploadStarted := time.Now()
	staged, err := node.Put(ctx, tk, "th1", name, io.TeeReader(io.LimitReader(rand.Reader, size), payloadSHA))
	if err != nil {
		t.Fatalf("stage %d MiB: %v", cfg.MiB, err)
	}
	upload := time.Since(uploadStarted)
	_, stageStaged := finalizeMeasureStreamInfo(ctx, t, js, stageStream)

	finalizeStarted := time.Now()
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", staged.Staged); err != nil {
		t.Fatalf("finalize %d MiB: %v", cfg.MiB, err)
	}
	finalize := time.Since(finalizeStarted)
	_, stageAfter := finalizeMeasureStreamInfo(ctx, t, js, stageStream)
	_, wsAfterPut := finalizeMeasureStreamInfo(ctx, t, js, wsStream)

	// The staged chunks must be gone: no message on the chunk subject (the
	// same proof TestFinalizeStagedObject uses) and no staged bytes left
	// beyond one small delete-marker — ObjectStore.Delete leaves a tombstone.
	id := strings.Split(staged.Staged.Staging, "/")[2]
	rawStage, err := js.Stream(ctx, stageStream)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawStage.GetLastMsgForSubject(ctx, "$O.stage-"+tk.String()+".C."+id); !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatalf("staged chunks remain after finalize: %v", err)
	}
	if stageAfter > stageBefore+4096 {
		t.Fatalf("staging stream kept %d bytes after purge (before %d)", stageAfter, stageBefore)
	}
	info, err := core.Stat(ctx, tk, "th1", name)
	if err != nil || info.Size != size {
		t.Fatalf("finalized %d MiB object size = %d, %v", cfg.MiB, info.Size, err)
	}
	// Read the finalized object back through the normal reader and compare
	// its length and SHA-256 with the payload hashed while generating it.
	// io.Copy into the hash never holds the object whole; any mismatch fails
	// the run.
	rc, err := core.Get(ctx, tk, "th1", name)
	if err != nil {
		t.Fatalf("read back %d MiB object: %v", cfg.MiB, err)
	}
	readBackSHA := sha256.New()
	readBackBytes, err := io.Copy(readBackSHA, rc)
	if err == nil {
		err = rc.Close()
	}
	if err != nil {
		t.Fatalf("read back %d MiB object: %v", cfg.MiB, err)
	}
	if readBackBytes != size {
		t.Fatalf("read back %d bytes, want %d", readBackBytes, size)
	}
	readBackMatch := bytes.Equal(readBackSHA.Sum(nil), payloadSHA.Sum(nil))
	if !readBackMatch {
		t.Fatalf("read back %d MiB object: SHA-256 mismatch with the generated payload", cfg.MiB)
	}
	// Leave the workspace as the run found it.
	if err := core.Delete(ctx, tk, "th1", name); err != nil {
		t.Fatalf("delete measured object: %v", err)
	}
	if err := core.Delete(ctx, tk, "th1", dekMarker); err != nil {
		t.Fatalf("delete %s: %v", dekMarker, err)
	}
	_, wsAfterDelete := finalizeMeasureStreamInfo(ctx, t, js, wsStream)

	ev := finalizeMeasureEvidence{
		MiB: cfg.MiB, Upload: upload, Finalize: finalize,
		PeakRSSBytes:     finalizeMeasurePeakRSS(),
		StageBytesBefore: stageBefore, StageBytesStaged: stageStaged, StageBytesAfter: stageAfter,
		WSBytesBefore: wsBefore, WSBytesAfterPut: wsAfterPut, WSBytesAfterDelete: wsAfterDelete,
		ReadBackBytes: readBackBytes, ReadBackSHA256Match: readBackMatch,
	}
	t.Logf("finalize-measure: {\"mib\":%d,\"upload_s\":%.3f,\"finalize_s\":%.3f,\"finalize_mib_s\":%.2f,\"upload_mib_s\":%.2f,\"peak_rss_bytes\":%d,\"stage_bytes_before\":%d,\"stage_bytes_staged\":%d,\"stage_bytes_after\":%d,\"readback_bytes\":%d,\"readback_sha256_match\":%t,\"ws_bytes_before\":%d,\"ws_bytes_after_put\":%d,\"ws_bytes_after_delete\":%d}",
		ev.MiB, ev.Upload.Seconds(), ev.Finalize.Seconds(),
		float64(ev.MiB)/ev.Finalize.Seconds(), float64(ev.MiB)/ev.Upload.Seconds(),
		ev.PeakRSSBytes, ev.StageBytesBefore, ev.StageBytesStaged, ev.StageBytesAfter,
		ev.ReadBackBytes, ev.ReadBackSHA256Match,
		ev.WSBytesBefore, ev.WSBytesAfterPut, ev.WSBytesAfterDelete)
	return ev
}

// TestFinalizeStagedMeasure measures the whole staged finalize path
// (stage-* publish, digest verify, ws-* Put, stage purge). Size and NATS
// target come from AR_FINALIZE_MEASURE_MIB and AR_FINALIZE_NATS_URL; the
// default is 100 MiB against the in-process server.
func TestFinalizeStagedMeasure(t *testing.T) {
	if testing.Short() {
		t.Skip("staged finalize measurement; AR_FINALIZE_MEASURE_MIB defaults to 100")
	}
	cfg, err := finalizeMeasureFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	runFinalizeMeasure(t, cfg)
}
