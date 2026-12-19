package agent_test

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// scriptedIssuerSource is a test double for the KV-backed issuer registry. It
// counts every authoritative read and returns a scripted answer.
type scriptedIssuerSource struct {
	mu       sync.Mutex
	calls    int
	issuer   appauth.Issuer
	sequence []error
	always   error
}

func (s *scriptedIssuerSource) Current(context.Context, string) (appauth.Issuer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.always != nil {
		return appauth.Issuer{}, s.always
	}
	idx := s.calls - 1
	if idx < len(s.sequence) && s.sequence[idx] != nil {
		return appauth.Issuer{}, s.sequence[idx]
	}
	iss := s.issuer
	iss.Generation = uint64(s.calls) // #nosec G115 -- s.calls is a bounded test counter.
	return iss, nil
}

func (s *scriptedIssuerSource) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// TestStepChecksGeneration proves the run reads the issuer entry's generation at
// every step boundary: the scripted source answers twice and then reports the
// issuer removed, and the run stops before the third step with reason policy.
func TestStepChecksGeneration(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		if n <= 2 {
			return toolCall("noop", "{}")
		}
		return text("done")
	})
	tool := &appNoopTool{}
	settings := appLimitSettings("t1", "s1")
	settings.Limits.ModelCalls = 5
	in := appRunInput(settings, "run-gen", time.Now().Unix())

	source := &scriptedIssuerSource{
		issuer:   appauth.Issuer{Iss: settings.Iss, DeploymentID: settings.Aud},
		sequence: []error{nil, nil, appauth.ErrRemoved},
	}
	w := appRunWorkflow(llmSrv, tools.NewRegistry(tool))
	w.Issuers = source
	h := startAppLimitsRun(t, w, settings, in)
	out := h.finish(ctx, t, in.RunID)

	if out.StopReason != "policy" {
		t.Fatalf("StopReason = %q, want policy", out.StopReason)
	}
	if got := source.count(); got != 3 {
		t.Fatalf("issuer generation reads = %d, want 3: one before each step including the refused one", got)
	}
	if got := tool.calls.Load(); got != 2 {
		t.Fatalf("tool calls = %d, want 2", got)
	}
}

// TestRegistryUnavailableFailsClosed proves a run stops before its next model
// call with reason registry_unavailable when the issuer registry cannot be read.
func TestRegistryUnavailableFailsClosed(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	llmSrv := scriptedLiteLLM(t, func(int32) []string { return text("should not run") })
	settings := appLimitSettings("t1", "s1")
	in := appRunInput(settings, "run-unavailable", time.Now().Unix())

	source := &scriptedIssuerSource{always: appauth.ErrUnavailable}
	w := appRunWorkflow(llmSrv, tools.NewRegistry())
	w.Issuers = source
	h := startAppLimitsRun(t, w, settings, in)
	out := h.finish(ctx, t, in.RunID)

	if out.StopReason != "registry_unavailable" {
		t.Fatalf("StopReason = %q, want registry_unavailable", out.StopReason)
	}
	if got := source.count(); got != 1 {
		t.Fatalf("issuer generation reads = %d, want 1", got)
	}
}

// TestIssuerRemovalStopsRunsWithPolicy proves removing an issuer from the KV
// registry stops its live run at the next step boundary with reason policy.
func TestIssuerRemovalStopsRunsWithPolicy(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	agent.ResetInflightForTest()

	_, js := testenv.NATS(t)
	initial := writeIssuerFile(t, "https://app.example")
	reg, err := appauth.LoadIssuers(initial, false)
	if err != nil {
		t.Fatalf("LoadIssuers(initial): %v", err)
	}
	if err := appauth.ApplyIssuers(ctx, js, reg, false, io.Discard); err != nil {
		t.Fatalf("ApplyIssuers(initial): %v", err)
	}
	node, err := appauth.LoadIssuersFromKV(ctx, js, false)
	if err != nil {
		t.Fatalf("LoadIssuersFromKV: %v", err)
	}

	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		if n == 1 {
			entered <- struct{}{}
			<-release
			return toolCall("noop", "{}")
		}
		return text("done")
	})
	tool := &appNoopTool{}
	settings := appLimitSettings("t1", "s1")
	in := appRunInput(settings, "run-removed", time.Now().Unix())

	w := appRunWorkflow(llmSrv, tools.NewRegistry(tool))
	w.Issuers = node
	w.Pub = events.NewPublisher(js)
	w.Audit = js
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&appSettingsThread{}),
	)
	key := agent.ThreadKey(tenancy.KeyFor(settings.Iss, settings.Tenant), in.ThreadID)
	var put agent.PutResult
	if err := ing.Call(ctx, "Thread", key, "PutSettings", settings, &put); err != nil {
		t.Fatalf("seed thread settings: %v", err)
	}
	if err := testenv.RelaySend(ctx, &ing, testenv.RelayWorkflow, "Run", in.RunID, "Run", in); err != nil {
		t.Fatalf("start run: %v", err)
	}

	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatalf("the run never reached its first tool call: %v", ctx.Err())
	case <-time.After(30 * time.Second):
		t.Fatal("the run never reached its first tool call")
	}

	removed := writeIssuerFile(t, "https://other.example")
	nextReg, err := appauth.LoadIssuers(removed, false)
	if err != nil {
		t.Fatalf("LoadIssuers(removed): %v", err)
	}
	if err := appauth.ApplyIssuers(ctx, js, nextReg, true, io.Discard); err != nil {
		t.Fatalf("ApplyIssuers(removal): %v", err)
	}
	close(release)

	out := waitWorkflowOutputForTest(ctx, t, &ing, in.RunID)
	if out.StopReason != "policy" {
		t.Fatalf("StopReason = %q, want policy", out.StopReason)
	}
}

// writeIssuerFile writes an issuer file with one dev issuer and returns its path.
func writeIssuerFile(t *testing.T, iss string) string {
	t.Helper()
	doc := "deployment_id: agent-runtime:test\nissuers:\n  - iss: " + iss + "\n    name: app\n    jwks_url: " + iss + "/jwks.json\n    dev: true\n"
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuer file: %v", err)
	}
	return path
}

// waitWorkflowOutputForTest waits for the workflow output without failing the
// test on the not-ready status, which waitWorkflowOutput handles for other tests.
func waitWorkflowOutputForTest(ctx context.Context, t *testing.T, ing *restatex.Ingress, runID string) agent.RunOutput {
	t.Helper()
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, ing, runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	return out
}
