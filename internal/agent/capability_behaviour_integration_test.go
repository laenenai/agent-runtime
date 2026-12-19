package agent_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// capabilityEndpoint is the test endpoint for one capability, on the issuer's
// origin so the registry accepts it.
func capabilityEndpoint(c appauth.Capability) appauth.Endpoint {
	return appauth.Endpoint{URL: appTestIssuer + "/svc", Audience: string(c) + "-aud"}
}

// newCapabilityRegistry loads an issuer file with the given capabilities
// enabled.
func newCapabilityRegistry(t *testing.T, jwksURL string, caps ...appauth.Capability) *appauth.Registry {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "deployment_id: %s\nissuers:\n  - iss: %s\n    name: app\n    jwks_url: %s\n", appTestDeploymentID, appTestIssuer, jwksURL)
	if len(caps) > 0 {
		b.WriteString("    capabilities:\n")
		for _, c := range caps {
			ep := capabilityEndpoint(c)
			fmt.Fprintf(&b, "      %s:\n        endpoint: %s\n        audience: %s\n", c, ep.URL, ep.Audience)
		}
	}
	path := writeCapabilityRegistryFile(t, b.String())
	reg, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("LoadIssuers: %v", err)
	}
	return reg
}

// writeCapabilityRegistryFile writes an issuer file to a test temp directory.
func writeCapabilityRegistryFile(t *testing.T, doc string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuer file: %v", err)
	}
	return path
}

// storedCapabilities reads a thread's capability snapshot through the Thread
// object's shared handler.
func storedCapabilities(ctx context.Context, t *testing.T, ing restatex.Ingress, key string) map[appauth.Capability]appauth.Endpoint {
	t.Helper()
	var got map[appauth.Capability]appauth.Endpoint
	if err := ing.Call(ctx, "Thread", key, "Capabilities", nil, &got); err != nil {
		t.Fatalf("Capabilities(%s): %v", key, err)
	}
	return got
}

// TestHoldRefusedWithoutSignalsAndLanding proves a settings document asking for
// approval_hold_seconds > 0 is refused failed_precondition hold_unavailable
// unless both the signals and landing capabilities are enabled, at CreateThread
// and UpdateThreadSettings.
func TestHoldRefusedWithoutSignalsAndLanding(t *testing.T) {
	signer := newAppTestSigner(t)
	jwksURL := appTestJWKS(t, signer)
	ing := appThreadsEndpoint(t)
	ctx, cancel := appContext(t)
	defer cancel()

	cases := []struct {
		name    string
		caps    []appauth.Capability
		allowed bool
	}{
		{name: "no capabilities", caps: nil, allowed: false},
		{name: "signals only", caps: []appauth.Capability{appauth.CapSignals}, allowed: false},
		{name: "landing only", caps: []appauth.Capability{appauth.CapLanding}, allowed: false},
		{name: "signals and landing", caps: []appauth.Capability{appauth.CapSignals, appauth.CapLanding}, allowed: true},
	}
	for i, tc := range cases {
		threadID := fmt.Sprintf("s%d", i)
		reg := newCapabilityRegistry(t, jwksURL, tc.caps...)
		client := appGateway(t, reg, ing)

		hold := appTestSettings("t1", threadID, "sp1", "o1", 1)
		hold.ApprovalHoldSeconds = 60
		_, err := createThread(ctx, client, signer.sign(t, appSettingsTyp, appTestPayload(hold)))
		if tc.allowed {
			if err != nil {
				t.Errorf("%s: CreateThread with hold > 0: %v", tc.name, err)
				continue
			}
		} else {
			if connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Errorf("%s: CreateThread with hold > 0 code = %v, want FailedPrecondition (err: %v)", tc.name, connect.CodeOf(err), err)
				continue
			}
			if !strings.Contains(err.Error(), "hold_unavailable") {
				t.Errorf("%s: CreateThread with hold > 0 error = %q, want hold_unavailable", tc.name, err)
			}
		}

		// An update that raises a stored 0 hold to a positive one follows the
		// same rule. If CreateThread above was allowed, the thread exists;
		// otherwise create it with hold 0 first.
		if tc.allowed {
			next := appTestSettings("t1", threadID, "sp1", "o1", 2)
			next.ApprovalHoldSeconds = 60
			if _, err := updateThread(ctx, client, signer.sign(t, appSettingsTyp, appTestPayload(next))); err != nil {
				t.Errorf("%s: UpdateThreadSettings with hold > 0: %v", tc.name, err)
			}
			continue
		}
		zero := appTestSettings("t1", threadID, "sp1", "o1", 1)
		zero.ApprovalHoldSeconds = 0
		if _, err := createThread(ctx, client, signer.sign(t, appSettingsTyp, appTestPayload(zero))); err != nil {
			t.Errorf("%s: CreateThread with hold 0: %v", tc.name, err)
			continue
		}
		next := appTestSettings("t1", threadID, "sp1", "o1", 2)
		next.ApprovalHoldSeconds = 60
		_, err = updateThread(ctx, client, signer.sign(t, appSettingsTyp, appTestPayload(next)))
		if connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Errorf("%s: UpdateThreadSettings with hold > 0 code = %v, want FailedPrecondition (err: %v)", tc.name, connect.CodeOf(err), err)
		} else if !strings.Contains(err.Error(), "hold_unavailable") {
			t.Errorf("%s: UpdateThreadSettings with hold > 0 error = %q, want hold_unavailable", tc.name, err)
		}
	}
}

// TestLostCapabilityTreatsHoldAsZero proves a live thread that loses a
// capability treats approval_hold_seconds as 0: its effective hold is zero and
// an unanswered approval times out, refusing the tool.
func TestLostCapabilityTreatsHoldAsZero(t *testing.T) {
	snapshot := map[appauth.Capability]appauth.Endpoint{
		appauth.CapSignals: capabilityEndpoint(appauth.CapSignals),
		appauth.CapLanding: capabilityEndpoint(appauth.CapLanding),
	}
	current := appauth.Issuer{
		Iss:          appTestIssuer,
		DeploymentID: appTestDeploymentID,
		Capabilities: map[appauth.Capability]appauth.Endpoint{
			appauth.CapLanding: capabilityEndpoint(appauth.CapLanding),
		},
	}
	if got := appauth.EffectiveHoldSeconds(600, snapshot, current); got != 0 {
		t.Fatalf("effective hold after losing signals = %d, want 0", got)
	}
	if got := appauth.EffectiveHoldSeconds(600, snapshot, appauth.Issuer{
		Iss: appTestIssuer, DeploymentID: appTestDeploymentID, Capabilities: snapshot,
	}); got != 600 {
		t.Fatalf("effective hold with signals and landing active = %d, want 600", got)
	}

	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var modelCalls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		modelCalls.Store(n)
		if n == 1 {
			return toolCall("write_note", `{"title":"test"}`)
		}
		return text("done")
	})
	tool := &approvalTool{}
	settings := appLimitSettings("t1", "s1")
	settings.ApprovalWaitSeconds = 1
	settings.ApprovalHoldSeconds = 600
	in := appRunInput(settings, "run-lost-cap", time.Now().Unix())
	in.Capabilities = snapshot

	w := appRunWorkflow(llmSrv, tools.NewRegistry(tool))
	w.Issuers = &scriptedIssuerSource{issuer: current}
	h := startAppLimitsRun(t, w, settings, in)
	out := h.finish(ctx, t, in.RunID)

	if got := tool.calls.Load(); got != 0 {
		t.Fatalf("write_note ran %d times, want 0", got)
	}
	if !messagesContain(out.Messages, "no approval within") {
		t.Errorf("the model was not told the approval timed out: %+v", out.Messages)
	}
	if out.StopReason != "final" {
		t.Errorf("StopReason = %q, want final", out.StopReason)
	}
	evs := replayEvents(ctx, t, h.js, in.RunID)
	for _, e := range evs {
		if e.Type != events.Custom {
			continue
		}
		var payload struct {
			Name   string `json:"name"`
			Reason string `json:"reason"`
		}
		if json.Unmarshal(e.Payload, &payload) == nil && payload.Name == "approval.resolved" && payload.Reason != "timeout" {
			t.Errorf("approval.resolved reason = %q, want timeout: the lost capability treats hold as 0", payload.Reason)
		}
	}
}

// TestApprovalUnavailableWhenWaitZero proves approval_wait_seconds = 0 refuses
// a tool that needs approval at once with the declared code
// approval_unavailable, without invoking the tool.
func TestApprovalUnavailableWhenWaitZero(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var modelCalls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		modelCalls.Store(n)
		if n == 1 {
			return toolCall("write_note", `{"title":"test"}`)
		}
		return text("done")
	})
	tool := &approvalTool{}
	settings := appLimitSettings("t1", "s1")
	settings.ApprovalWaitSeconds = 0
	settings.ApprovalHoldSeconds = 0
	in := appRunInput(settings, "run-no-wait", time.Now().Unix())

	h := startAppLimitsRun(t, appRunWorkflow(llmSrv, tools.NewRegistry(tool)), settings, in)
	out := h.finish(ctx, t, in.RunID)

	if got := tool.calls.Load(); got != 0 {
		t.Fatalf("write_note ran %d times, want 0", got)
	}
	if got := modelCalls.Load(); got != 2 {
		t.Errorf("model calls = %d, want 2", got)
	}
	if !messagesContain(out.Messages, "approval_unavailable") {
		t.Errorf("the model was not told approval_unavailable: %+v", out.Messages)
	}
	evs := replayEvents(ctx, t, h.js, in.RunID)
	found := false
	for _, e := range evs {
		if e.Type != events.Custom {
			continue
		}
		var payload struct {
			Name   string `json:"name"`
			Reason string `json:"reason"`
		}
		if json.Unmarshal(e.Payload, &payload) == nil &&
			payload.Name == "approval.resolved" && payload.Reason == "approval_unavailable" {
			found = true
		}
	}
	if !found {
		t.Error("events lack an approval.resolved with reason approval_unavailable")
	}
}

// TestCapabilityOffAppliesToLiveThreads covers the R3/R7 parts of capability
// removal: credential injection, signal delivery and held runs. Those runtime
// features do not exist in R1, so each part is a skipped stub naming the task
// that enables it.
func TestCapabilityOffAppliesToLiveThreads(t *testing.T) {
	t.Run("connections stop injecting", func(t *testing.T) {
		t.Skip("R7 credentials and context task enables connection credential injection; CAP-7/CAP-11")
	})
	t.Run("signals stop and pending ones are dropped and audited", func(t *testing.T) {
		t.Skip("R3 controls and approvals task enables run signals and the outbox; CAP-4/CAP-7")
	})
	t.Run("held run expires at hold end without continuation", func(t *testing.T) {
		t.Skip("R3 controls and approvals task enables held runs and approval expiry; CAP-9")
	})
}

// TestCapabilityOnOnlyNewThreads proves turning a capability on applies to new
// threads only: a thread's snapshot is taken at CreateThread, the response
// returns that snapshot, and a replay on a newer registry keeps the original
// snapshot.
func TestCapabilityOnOnlyNewThreads(t *testing.T) {
	signer := newAppTestSigner(t)
	jwksURL := appTestJWKS(t, signer)
	ing := appThreadsEndpoint(t)
	ctx, cancel := appContext(t)
	defer cancel()

	off := appGateway(t, newCapabilityRegistry(t, jwksURL), ing)
	onReg := newCapabilityRegistry(t, jwksURL, appauth.CapContext)
	on := appGateway(t, onReg, ing)

	oldSettings := appTestSettings("t1", "old", "sp1", "o1", 1)
	oldSettings.ApprovalHoldSeconds = 0
	oldRaw := signer.sign(t, appSettingsTyp, appTestPayload(oldSettings))
	oldCreated, err := createThread(ctx, off, oldRaw)
	if err != nil {
		t.Fatalf("CreateThread old thread on the off registry: %v", err)
	}
	if got := len(oldCreated.GetCapabilities()); got != 0 {
		t.Errorf("old thread CreateThreadResponse capabilities = %d, want 0", got)
	}

	newSettings := appTestSettings("t1", "new", "sp1", "o1", 1)
	newSettings.ApprovalHoldSeconds = 0
	newCreated, err := createThread(ctx, on, signer.sign(t, appSettingsTyp, appTestPayload(newSettings)))
	if err != nil {
		t.Fatalf("CreateThread new thread on the on registry: %v", err)
	}
	if grants := newCreated.GetCapabilities(); len(grants) != 1 ||
		grants[0].GetName() != string(appauth.CapContext) ||
		grants[0].GetEndpoint() != appTestIssuer+"/svc" ||
		grants[0].GetAudience() != "context-aud" {
		t.Errorf("new thread CreateThreadResponse capabilities = %+v, want one context grant endpoint %q audience context-aud",
			grants, appTestIssuer+"/svc")
	}

	replayed, err := createThread(ctx, on, oldRaw)
	if err != nil {
		t.Fatalf("replay old thread on the on registry: %v", err)
	}
	if got := len(replayed.GetCapabilities()); got != 0 {
		t.Errorf("replayed old thread CreateThreadResponse capabilities = %d, want the original empty snapshot", got)
	}

	oldSnapshot := storedCapabilities(ctx, t, ing, appInternalKey("t1", "old"))
	if len(oldSnapshot) != 0 {
		t.Errorf("stored old thread snapshot = %v, want empty", oldSnapshot)
	}
	current, ok := onReg.Lookup(appTestIssuer)
	if !ok {
		t.Fatal("the on registry does not hold the test issuer")
	}
	if _, status := appauth.EffectiveCapability(oldSnapshot, current, appauth.CapContext); status != appauth.CapabilityOff {
		t.Errorf("effective context capability for the old thread = %q, want off", status)
	}
	newSnapshot := storedCapabilities(ctx, t, ing, appInternalKey("t1", "new"))
	if _, status := appauth.EffectiveCapability(newSnapshot, current, appauth.CapContext); status != appauth.CapabilityActive {
		t.Errorf("effective context capability for the new thread = %q, want active", status)
	}
}
