package agent_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/modelkeys"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestAbandonRefusedWithinGrace (R3 Task 16, C2): Run/Abandon is public, so
// it checks eligibility itself, inside its record CAS. Called for a live run
// still within its maximum end plus the grace, it answers not won and changes
// nothing: the record keeps its revision and the run stays live.
func TestAbandonRefusedWithinGrace(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, _, _, started, open := blockedRunWorld(t)
	defer open()
	runID := w.start(w.newMJTI())
	<-started

	runs, err := w.js.KeyValue(w.ctx, runrecord.BucketRuns)
	if err != nil {
		t.Fatalf("runs bucket: %v", err)
	}
	before, err := runs.Get(w.ctx, w.tk.String()+"."+runID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	won := true
	if err := w.ing.Call(w.ctx, "Run", runID, "Abandon", nil, &won); err != nil {
		t.Fatalf("Abandon: %v", err)
	}
	if won {
		t.Fatal("Abandon of a run within its maximum end plus the grace won")
	}
	after, err := runs.Get(w.ctx, w.tk.String()+"."+runID)
	if err != nil || after.Revision() != before.Revision() {
		t.Fatalf("record revision %d -> %v (%v); want unchanged", before.Revision(), after, err)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateRunning || rec.Abandoned {
		t.Fatalf("run record = %q abandoned=%v, want running", rec.State, rec.Abandoned)
	}
	live, err := w.records.ScanLive(w.ctx)
	if err != nil {
		t.Fatalf("ScanLive: %v", err)
	}
	found := false
	for _, l := range live {
		found = found || (l.Run == runID && l.State == runrecord.StateRunning)
	}
	if !found {
		t.Fatal("a refused Abandon changed the live set")
	}
}

// TestAbandonSweepsShareOneInvocation (R3 Task 16, I2): the sweep sends
// Run/Abandon with the idempotency key abandon:<run>:<hour>:<MAC>, so
// repeated sweeps in one hour (and sweeps on other replicas) attach to one
// invocation per stuck run instead of starting another while the first still
// retries.
func TestAbandonSweepsShareOneInvocation(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	var failing atomic.Bool
	failing.Store(true)
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		if step == "abandon-before-cas" && failing.Load() {
			return errTransient
		}
		return nil
	}))
	w, _, _, started, open := blockedRunWorld(t)
	defer open()
	runID := w.start(w.newMJTI())
	<-started
	t.Cleanup(agent.SetStuckRunGraceForTest(-time.Hour))

	// Every sweep uses one clock reading, so all of them fall in the same
	// hour and share one idempotency key.
	sweepNow := time.Now()
	// Two sweeps while Abandon keeps failing before its write: each call
	// times out, and the run stays a candidate.
	for i := 0; i < 2; i++ {
		sctx, cancel := context.WithTimeout(w.ctx, 3*time.Second)
		if n, err := w.wf.AbandonStuckRuns(sctx, sweepNow); err != nil || n != 0 {
			cancel()
			t.Fatalf("sweep %d while failing = %d, %v; want 0", i+1, n, err)
		}
		cancel()
	}
	failing.Store(false)
	deadline := time.Now().Add(2 * time.Minute)
	for w.runRecord(t, runID).State == runrecord.StateRunning {
		if time.Now().After(deadline) {
			t.Fatal("the run was never abandoned")
		}
		if _, err := w.wf.AbandonStuckRuns(w.ctx, sweepNow); err != nil {
			t.Fatalf("sweep: %v", err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	requireAbandonedRecord(t, w, runID)
	rows := testenv.RestateQuery(t, *w.ing, fmt.Sprintf(
		"SELECT id FROM sys_invocation WHERE target_service_name = 'Run' AND target_handler_name = 'Abandon' AND target_service_key = '%s'", runID))
	if len(rows) != 1 {
		t.Fatalf("Run/Abandon invocations for the run = %d, want 1: %v", len(rows), rows)
	}
}

// testAbandonKeys computes abandon key MACs under a fixed test secret, as
// modelkeys.Resolver does under the runtime's shared secret.
type testAbandonKeys struct{}

func (testAbandonKeys) AbandonKeyMAC(_ context.Context, run string, hour int64) (string, error) {
	mac := hmac.New(sha256.New, []byte("test-abandon-secret"))
	_, _ = fmt.Fprintf(mac, "%d:%s:%d", len(run), run, hour)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16]), nil
}

// testMCPKeys computes MCP idempotency keys under a fixed test secret, as
// modelkeys.Resolver does under the runtime's shared secret (R3 Task 16g).
type testMCPKeys struct{}

func (testMCPKeys) MCPIdempotencyKey(_ context.Context, run, step string) (string, error) {
	return modelkeys.MCPIdempotencyKeyWith([]byte("test-mcp-secret"), run, step), nil
}

// TestAbandonPlantedRefusalDoesNotDelay (R3 Task 16, I-A): a refusal cached
// under a key someone at the ingress can guess (the plain abandon:<run>, or
// the right hour with a wrong MAC) is never the key the sweep uses, so it
// does not delay the real abandon. R3 Task 16g: planted at the RunGate the
// sweep calls as well as at the (test-registered public) Run/Abandon.
func TestAbandonPlantedRefusalDoesNotDelay(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, _, _, started, open := blockedRunWorld(t)
	defer open()
	runID := w.start(w.newMJTI())
	<-started

	// Within the grace Abandon refuses; plant those refusals under guessable
	// keys.
	now := time.Now()
	hour := strconv.FormatInt(now.Unix()/3600, 10)
	for _, key := range []string{
		"abandon:" + runID,
		"abandon:" + runID + ":" + hour + ":AAAAAAAAAAAAAAAAAAAAAA",
	} {
		won := true
		if err := w.ing.CallIdempotent(w.ctx, "Run", runID, "Abandon", key, nil, &won); err != nil || won {
			t.Fatalf("planted Abandon under %q = %v, %v; want a refusal", key, won, err)
		}
		// R3 Task 16g: the sweep calls RunGate/Abandon, so plant there too,
		// unsigned (a 403 is cached under the key).
		unsigned := *w.ing
		unsigned.Caller = nil
		requireCallerRefused(t, "planted RunGate/Abandon under "+key, agent.CallRunAbandon(w.ctx, &unsigned, runID, key, &won))
	}

	t.Cleanup(agent.SetStuckRunGraceForTest(-time.Hour))
	if n, err := w.wf.AbandonStuckRuns(w.ctx, now); err != nil || n != 1 {
		t.Fatalf("sweep after the planted refusals = %d, %v; want 1", n, err)
	}
	requireAbandonedRecord(t, w, runID)
}
