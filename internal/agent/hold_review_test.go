package agent_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/tools"
	restate "github.com/restatedev/sdk-go"
)

// capabilityDocIssuer is one issuer entry rendered into a capability registry
// test document.
type capabilityDocIssuer struct {
	iss  string
	name string
	caps map[appauth.Capability]appauth.Endpoint
}

// capabilityDocFor renders a capability registry YAML document for the given
// issuers (used when a test needs more than one issuer).
func capabilityDocFor(issuers ...capabilityDocIssuer) string {
	var b strings.Builder
	fmt.Fprintf(&b, "deployment_id: %s\nissuers:\n", appTestDeploymentID)
	for _, iss := range issuers {
		fmt.Fprintf(&b, "  - iss: %s\n    name: %s\n    jwks_url: %s/jwks.json\n    dev: true\n", iss.iss, iss.name, iss.iss)
		if len(iss.caps) > 0 {
			b.WriteString("    capabilities:\n")
			for _, c := range []appauth.Capability{appauth.CapSignals, appauth.CapLanding} {
				ep, ok := iss.caps[c]
				if !ok {
					continue
				}
				fmt.Fprintf(&b, "      %s:\n        endpoint: %s\n        audience: %s\n", c, ep.URL, ep.Audience)
			}
		}
	}
	return b.String()
}

// applyCapabilityDoc writes doc to the issuers KV bucket and returns the loaded
// desired registry.
func applyCapabilityDoc(ctx context.Context, t *testing.T, h *capabilityHarness, doc string, confirm bool) *appauth.Registry {
	t.Helper()
	path := writeCapabilityRegistryFile(t, doc)
	desired, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("LoadIssuers: %v", err)
	}
	if err := appauth.ApplyIssuers(ctx, h.js, desired, confirm, io.Discard); err != nil {
		t.Fatalf("ApplyIssuers: %v", err)
	}
	return desired
}

func seedHeldForIssuer(ctx context.Context, t *testing.T, h *capabilityHarness, issuer, run, approvalID, mjti string) tenancy.Key {
	t.Helper()
	tk := tenancy.KeyFor(issuer, "t1")
	at := appauth.InternalThreadID(issuer, "s1")
	if err := h.records.Put(ctx, run, runrecord.Record{
		TenantKey:       tk,
		IssuerKey:       tenancy.IssuerKeyFor(issuer),
		AT:              at,
		MJTI:            mjti,
		State:           runrecord.StateHeld,
		PendingApproval: approvalID,
	}); err != nil {
		t.Fatalf("records.Put(%s): %v", run, err)
	}
	return tk
}

func runStateFor(ctx context.Context, t *testing.T, h *capabilityHarness, tk tenancy.Key, run string) string {
	t.Helper()
	rec, err := h.records.Get(ctx, tk, run)
	if err != nil {
		t.Fatalf("records.Get(%s): %v", run, err)
	}
	return rec.State
}

// TestCapabilityWatcherSkipsPermanentFailure proves a permanently failing held
// run (an ingress 4xx or a purged approval) is skipped and counted on
// agentruntime.app.refusals instead of being retried forever; the rest of the
// sweep still expires.
func TestCapabilityWatcherSkipsPermanentFailure(t *testing.T) {
	collect, restoreMetrics := telemetry.InstallTestMetricReader()
	t.Cleanup(restoreMetrics)

	h := newCapabilityHarness(t)
	h.seedHeld("run_perm_4xx", "aw_perm_4xx", "mjti_perm_4xx")
	h.seedHeld("run_perm_purged", "aw_perm_purged", "mjti_perm_purged")
	h.seedHeld("run_ok", "aw_ok", "mjti_ok")

	var mu sync.Mutex
	attempts := map[string]int{}
	const (
		run4xx    = "run_perm_4xx"
		runPurged = "run_perm_purged"
		runOK     = "run_ok"
	)
	h.ing.fail = func(_, key string) error {
		run := key[strings.LastIndexByte(key, '/')+1:]
		mu.Lock()
		attempts[run]++
		mu.Unlock()
		switch run {
		case run4xx:
			return &restatex.HTTPError{Status: http.StatusConflict, Body: `{"message":"approval not found"}`}
		case runPurged:
			return restate.TerminalErrorf("run signals: approval record is not found")
		}
		return nil
	}
	restore := agent.SetCapabilityRetryForTest(5*time.Millisecond, 10*time.Millisecond, func(ctx context.Context, d time.Duration) error {
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	})
	t.Cleanup(restore)

	reg := newCapabilityRegistry(t, appTestIssuer+"/jwks.json", appauth.CapLanding)
	watchCtx, stopWatch := context.WithCancel(h.ctx)
	t.Cleanup(stopWatch)
	done := make(chan struct{})
	go func() {
		defer close(done)
		agent.WatchIssuerCapabilityRemovals(watchCtx, reg, h.w)
	}()
	waitRunState(h.ctx, t, h.records, h.tk, runOK, runrecord.StateFinished)

	deadline := time.Now().Add(5 * time.Second)
	var refusals int64
	for {
		for _, p := range collect() {
			if p.Name == "agentruntime.app.refusals" && p.Labels["reason"] == "capability_off" {
				if p.Labels["app"] != "app" || p.Labels["typ"] != "run" {
					t.Errorf("permanent failure refusal labels = %v, want app=app typ=run", p.Labels)
				}
				refusals += p.Value
			}
		}
		if refusals >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if refusals != 2 {
		t.Errorf("permanent skip refusals = %d, want 2 (one per permanent run)", refusals)
	}
	for _, run := range []string{run4xx, runPurged} {
		if got := h.state(run); got != runrecord.StateHeld {
			t.Errorf("%s state = %q, want held (permanent failure skipped)", run, got)
		}
		mu.Lock()
		got := attempts[run]
		mu.Unlock()
		if got != 1 {
			t.Errorf("%s transition attempts = %d, want 1 (permanent failures are not retried)", run, got)
		}
	}
	stopWatch()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("capability watcher did not stop")
	}
}

// TestCapabilityExpiry404IsRetried proves an ingress 404 (for example a service
// not registered yet during startup or redeploy) is transient: the run is
// retried and later succeeds instead of being skipped as permanent.
func TestCapabilityExpiry404IsRetried(t *testing.T) {
	h := newCapabilityHarness(t)
	h.seedHeld("run_404", "aw_404", "mjti_404")
	var mu sync.Mutex
	calls := 0
	h.ing.fail = func(_, key string) error {
		if !strings.HasSuffix(key, "/run_404") {
			return nil
		}
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n == 1 {
			return &restatex.HTTPError{Status: http.StatusNotFound, Body: `{"message":"service not found"}`}
		}
		return nil
	}
	restoreRetry := agent.SetCapabilityRetryForTest(5*time.Millisecond, 10*time.Millisecond, func(ctx context.Context, d time.Duration) error {
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	})
	t.Cleanup(restoreRetry)

	reg := newCapabilityRegistry(t, appTestIssuer+"/jwks.json", appauth.CapLanding)
	agent.WatchIssuerCapabilityRemovals(h.ctx, reg, h.w)
	if got := h.state("run_404"); got != runrecord.StateFinished {
		t.Fatalf("run_404 state = %q, want finished after retrying the 404", got)
	}
	mu.Lock()
	gotCalls := calls
	mu.Unlock()
	if gotCalls < 2 {
		t.Errorf("Transition calls = %d, want at least 2 (the 404 was retried)", gotCalls)
	}
}

// TestCapabilityWatcherStartsDespiteFailedSweep proves the change loop starts
// and handles removals even while the startup sweep is failing transiently.
func TestCapabilityWatcherStartsDespiteFailedSweep(t *testing.T) {
	h := newCapabilityHarness(t)
	denied := map[appauth.Capability]appauth.Endpoint{
		appauth.CapLanding: capabilityEndpoint(appauth.CapLanding),
	}
	applyCapabilityDoc(h.ctx, t, h, capabilityRegistryDoc(denied), true)
	reg, err := appauth.LoadIssuersFromKV(h.ctx, h.js, false)
	if err != nil {
		t.Fatalf("LoadIssuersFromKV: %v", err)
	}
	h.seedHeld("run_startup_fails", "aw_startup_fails", "mjti_startup_fails")

	startupAttempted := make(chan struct{}, 1)
	restoreHook := agent.SetBeforeCapabilityExpiryForTest(func(run string) error {
		if run == "run_startup_fails" {
			select {
			case startupAttempted <- struct{}{}:
			default:
			}
			return errors.New("startup sweep unavailable")
		}
		return nil
	})
	t.Cleanup(restoreHook)
	// Keep the failing startup sweep blocked in its retry wait: the change
	// loop must still start and process the registry change on its own.
	restoreRetry := agent.SetCapabilityRetryForTest(5*time.Millisecond, 10*time.Millisecond, func(ctx context.Context, _ time.Duration) error {
		<-ctx.Done()
		return ctx.Err()
	})
	t.Cleanup(restoreRetry)

	watchCtx, stopWatch := context.WithCancel(h.ctx)
	t.Cleanup(stopWatch)
	done := make(chan struct{})
	go func() {
		defer close(done)
		agent.WatchIssuerCapabilityRemovals(watchCtx, reg, h.w)
	}()
	select {
	case <-startupAttempted:
	case <-time.After(10 * time.Second):
		t.Fatal("startup sweep never attempted the failing run")
	}

	// Seed a second held run after the startup sweep listed its work, then
	// apply a registry change that only the change loop can deliver.
	h.seedHeld("run_change", "aw_change", "mjti_change")
	applyCapabilityDoc(h.ctx, t, h, capabilityRegistryDoc(nil), true)
	waitRunState(h.ctx, t, h.records, h.tk, "run_change", runrecord.StateFinished)
	if got := h.state("run_startup_fails"); got != runrecord.StateHeld {
		t.Errorf("run_startup_fails state = %q, want held (its transient failure remains)", got)
	}
	stopWatch()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("capability watcher did not stop")
	}
}

// TestCapabilityWatcherResweepsAfterOverflow proves a change dropped because a
// subscription's buffer overflowed makes the watcher run the full
// sweepLostCapabilityHolds, expiring a held run whose own change was lost.
func TestCapabilityWatcherResweepsAfterOverflow(t *testing.T) {
	const issuerB = "https://second.example"
	capsA := map[appauth.Capability]appauth.Endpoint{
		appauth.CapSignals: capabilityEndpoint(appauth.CapSignals),
		appauth.CapLanding: capabilityEndpoint(appauth.CapLanding),
	}
	capsB := map[appauth.Capability]appauth.Endpoint{
		appauth.CapSignals: {URL: issuerB + "/svc", Audience: "app-b-signals-aud"},
		appauth.CapLanding: {URL: issuerB + "/svc", Audience: "app-b-landing-aud"},
	}
	docFor := func(a, b map[appauth.Capability]appauth.Endpoint) string {
		return capabilityDocFor(
			capabilityDocIssuer{iss: appTestIssuer, name: "app", caps: a},
			capabilityDocIssuer{iss: issuerB, name: "app-b", caps: b},
		)
	}
	h := newCapabilityHarness(t)
	applyCapabilityDoc(h.ctx, t, h, docFor(capsA, capsB), false)
	reg, err := appauth.LoadIssuersFromKV(h.ctx, h.js, false)
	if err != nil {
		t.Fatalf("LoadIssuersFromKV: %v", err)
	}
	tkA := seedHeldForIssuer(h.ctx, t, h, appTestIssuer, "run_overflow_a", "aw_overflow_a", "mjti_overflow_a")
	tkB := seedHeldForIssuer(h.ctx, t, h, issuerB, "run_overflow_b", "aw_overflow_b", "mjti_overflow_b")

	blockedB := make(chan struct{})
	releaseB := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseB) }) }
	t.Cleanup(release)
	var hookMu sync.Mutex
	blockedOnce := false
	restoreHook := agent.SetBeforeCapabilityExpiryForTest(func(run string) error {
		if run != "run_overflow_b" {
			return nil
		}
		hookMu.Lock()
		first := !blockedOnce
		blockedOnce = true
		hookMu.Unlock()
		if first {
			close(blockedB)
			select {
			case <-releaseB:
			case <-h.ctx.Done():
				return h.ctx.Err()
			}
		}
		return nil
	})
	t.Cleanup(restoreHook)
	restoreRetry := agent.SetCapabilityRetryForTest(5*time.Millisecond, 10*time.Millisecond, func(ctx context.Context, d time.Duration) error {
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	})
	t.Cleanup(restoreRetry)

	watchCtx, stopWatch := context.WithCancel(h.ctx)
	t.Cleanup(stopWatch)
	done := make(chan struct{})
	go func() {
		defer close(done)
		agent.WatchIssuerCapabilityRemovals(watchCtx, reg, h.w)
	}()
	// Let the startup sweep (which has no work) and subscription settle.
	time.Sleep(150 * time.Millisecond)

	// Remove signals from B; the watcher blocks expiring B's held run, keeping
	// the change loop busy while we overflow its subscription buffer.
	deniedB := map[appauth.Capability]appauth.Endpoint{
		appauth.CapLanding: {URL: issuerB + "/svc", Audience: "app-b-landing-aud"},
	}
	applyCapabilityDoc(h.ctx, t, h, docFor(capsA, deniedB), true)
	select {
	case <-blockedB:
	case <-time.After(10 * time.Second):
		t.Fatal("watcher never began expiring the blocking run")
	}

	// Fill the subscriber buffer (capacity 64) with changes for B, then remove
	// A's signals; A's change is the one dropped by overflow.
	expectedBGen := uint64(2)
	waitGen := func(iss string, want uint64) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			got, ok := reg.Lookup(iss)
			if ok && got.Generation >= want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("issuer %s generation = %d (ok=%v), want >= %d", iss, got.Generation, ok, want)
			}
			time.Sleep(time.Millisecond)
		}
	}
	for i := 1; i <= 64; i++ {
		deniedB[appauth.CapLanding] = appauth.Endpoint{URL: issuerB + "/svc", Audience: fmt.Sprintf("app-b-landing-%d", i)}
		applyCapabilityDoc(h.ctx, t, h, docFor(capsA, deniedB), true)
		expectedBGen++
		waitGen(issuerB, expectedBGen)
		// Let consume publish the change after setEntry.
		time.Sleep(2 * time.Millisecond)
	}
	deniedA := map[appauth.Capability]appauth.Endpoint{
		appauth.CapLanding: capabilityEndpoint(appauth.CapLanding),
	}
	applyCapabilityDoc(h.ctx, t, h, docFor(deniedA, deniedB), true)
	waitGen(appTestIssuer, 2)
	time.Sleep(20 * time.Millisecond)

	release()
	waitRunState(h.ctx, t, h.records, tkA, "run_overflow_a", runrecord.StateFinished)
	if got := runStateFor(h.ctx, t, h, tkB, "run_overflow_b"); got != runrecord.StateFinished {
		t.Errorf("run_overflow_b state = %q, want finished", got)
	}
	stopWatch()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("capability watcher did not stop")
	}
}

// capturingPublisher records every event passed to Publish and forwards it to
// the real publisher.
type capturingPublisher struct {
	mu  sync.Mutex
	pub events.Publisher
	evs []events.Event
}

func (p *capturingPublisher) Publish(ctx context.Context, e events.Event) error {
	p.mu.Lock()
	p.evs = append(p.evs, e)
	p.mu.Unlock()
	return p.pub.Publish(ctx, e)
}

func (p *capturingPublisher) events() []events.Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]events.Event(nil), p.evs...)
}

// TestCapabilityOffEventIDDeterministic proves two publishes of the same
// approval's capability_off transition carry the same deterministic event id,
// and NATS message deduplication stores only one message.
func TestCapabilityOffEventIDDeterministic(t *testing.T) {
	h := newCapabilityHarness(t)
	capPub := &capturingPublisher{pub: events.NewPublisher(h.js)}
	h.w.Pub = capPub
	h.seedHeld("run_cap_det", "aw_cap_det", "mjti_cap_det")
	if err := h.w.ExpireOnCapabilityRemoval(h.ctx, appTestIssuer); err != nil {
		t.Fatalf("first ExpireOnCapabilityRemoval: %v", err)
	}
	// Simulate another replica / retry seeing the run still held while the
	// approval is already expired: put the run record back to held and expire
	// it again.
	h.seedHeld("run_cap_det", "aw_cap_det", "mjti_cap_det")
	if err := h.w.ExpireOnCapabilityRemoval(h.ctx, appTestIssuer); err != nil {
		t.Fatalf("second ExpireOnCapabilityRemoval: %v", err)
	}
	evs := capPub.events()
	if len(evs) != 2 {
		t.Fatalf("capability_off publishes = %d, want 2 (one per sweep)", len(evs))
	}
	if evs[0].EventID == "" || evs[0].EventID != evs[1].EventID {
		t.Errorf("capability_off event ids = %q and %q, want the same non-empty id", evs[0].EventID, evs[1].EventID)
	}
	stored := 0
	for _, p := range historyResolvedEvents(h.ctx, t, h.js, "run_cap_det") {
		if p.ApprovalID == "aw_cap_det" && p.Reason == "capability_off" {
			stored++
		}
	}
	if stored != 1 {
		t.Errorf("stored capability_off events = %d, want 1 with Nats-Msg-Id dedupe", stored)
	}
}

// TestHoldRecordCASLossTerminal proves losing the running -> held run-record
// CAS when the run was not cancelled ends the invocation with a terminal,
// fixed-reason error instead of retrying forever.
func TestHoldRecordCASLossTerminal(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 3,
		holdSecs: 600,
		regTools: []tools.Tool{tool},
		script: func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		},
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	_ = waitApprovalRequest(w.ctx, t, w.js, runID)

	var hookCalls atomic.Int32
	var hookErrMu sync.Mutex
	var hookErr error
	restore := agent.SetBeforeHoldRecordCASForTest(func(string) error {
		hookCalls.Add(1)
		_, err := w.records.SetState(w.ctx, w.tk, runID, runrecord.StateRunning, runrecord.StateFinished)
		hookErrMu.Lock()
		if err != nil && hookErr == nil {
			hookErr = err
		}
		hookErrMu.Unlock()
		return nil
	})
	t.Cleanup(restore)

	deadline := time.Now().Add(25 * time.Second)
	for {
		var out agent.RunOutput
		err := w.ing.WorkflowOutput(w.ctx, "Run", runID, &out)
		if err == nil {
			t.Fatalf("Run finished with output %+v, want the terminal hold-record error", out)
		}
		var httpErr *restatex.HTTPError
		if errors.As(err, &httpErr) &&
			httpErr.Status != 470 &&
			(httpErr.Status != http.StatusNotFound || !strings.Contains(httpErr.Body, "invocation not found")) {
			if !strings.Contains(httpErr.Body, "hold run record did not move to held") &&
				!strings.Contains(err.Error(), "hold run record did not move to held") {
				t.Fatalf("terminal error = %v, want fixed reason hold run record did not move to held", err)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("run did not fail terminally; still pending or retrying: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	hookErrMu.Lock()
	gotHookErr := hookErr
	hookErrMu.Unlock()
	if gotHookErr != nil {
		t.Fatalf("losing run-record CAS hook: %v", gotHookErr)
	}
	if got := hookCalls.Load(); got != 1 {
		t.Errorf("before-record-CAS hook calls = %d, want 1 (no retry after terminal error)", got)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateFinished {
		t.Errorf("run record state = %q, want finished", rec.State)
	}
}
