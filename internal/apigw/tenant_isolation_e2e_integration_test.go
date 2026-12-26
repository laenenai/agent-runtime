package apigw_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	opsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/ops/v1"
	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// The tenant-isolation proof uses two issuers and one raw tenant id. Issuer A is
// the fake App the e2e world starts; issuer B is the dev run-token issuer. The
// raw tenant id is distinctive so its absence can be checked by simple substring
// across every telemetry sink with no exceptions.
const (
	isoTenant = "rawtenantX9Q7"
	isoThread = "thr_01JTENANTISOLATION000000000001"
)

// isoAppSettings is one version of the shared thread's settings as App signs it.
func isoAppSettings(version uint64, modelCalls uint32) appauth.Settings {
	return appauth.Settings{
		Iss:     e2eIss,
		Aud:     e2eDeployment,
		Thread:  isoThread,
		Tenant:  isoTenant,
		Space:   e2eSpace,
		Owner:   e2eOwner,
		IAT:     time.Now().Unix(),
		Version: version,
		Ceiling: labels.Label{Level: "internal"},
		Limits: appauth.Limits{
			ModelCalls:         modelCalls,
			Seconds:            600,
			MaxApprovalsPerRun: 1,
			MaxRunSeconds:      600,
		},
		ApprovalWaitSeconds: 10,
		ApprovalHoldSeconds: 600,
		ModelPolicy:         appauth.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_LOCAL"}},
	}
}

// appToken signs a fresh App message token for the shared thread and tenant.
func (w *e2eWorld) appToken(inputs, messagesDigest string) string {
	w.jtis++
	now := time.Now()
	return w.app.SignMessage(appauth.MessageToken{
		Iss:             e2eIss,
		Sub:             e2ePerson,
		Tenant:          isoTenant,
		Thread:          isoThread,
		SettingsVersion: 1,
		Inputs:          inputs,
		Messages:        messagesDigest,
		JTI:             fmt.Sprintf("jti_iso_kin_%d_%d", now.UnixNano(), w.jtis),
		IAT:             now.Unix(),
		EXP:             now.Unix() + 900,
	})
}

// devToken mints a fresh issuer B run token for the shared thread and tenant.
// Every request gets its own token so replay cannot be mistaken for an ownership
// refusal.
func (w *e2eWorld) devToken(t *testing.T, roles ...string) string {
	t.Helper()
	if len(roles) == 0 {
		roles = []string{"member"}
	}
	w.jtis++
	now := time.Now()
	raw, err := w.devIssuer.Mint(authn.RunClaims{
		Issuer:    authtest.DefaultIssuer,
		Subject:   "dev_user",
		Tenant:    isoTenant,
		Space:     e2eSpace,
		Thread:    isoThread,
		Label:     "internal",
		Roles:     roles,
		IssuedAt:  now,
		ExpiresAt: now.Add(15 * time.Minute),
		JTI:       fmt.Sprintf("jti_iso_dev_%d_%d", now.UnixNano(), w.jtis),
	}, authtest.Options{})
	if err != nil {
		t.Fatalf("mint issuer B run token: %v", err)
	}
	return raw
}

// waitIsoAuditRecord waits for one run's audit record on the subject of key and
// returns the record and the subject it arrived on.
func waitIsoAuditRecord(ctx context.Context, t *testing.T, js jetstream.JetStream, key tenancy.Key, runID string) (audit.RunRecord, string) {
	t.Helper()
	stream, err := js.Stream(ctx, natsx.StreamAuditEvents)
	if err != nil {
		t.Fatalf("Stream %s: %v", natsx.StreamAuditEvents, err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		info, err := stream.Info(ctx)
		if err != nil {
			t.Fatalf("audit stream info: %v", err)
		}
		for seq := uint64(1); seq <= info.State.LastSeq; seq++ {
			msg, err := stream.GetMsg(ctx, seq)
			if err != nil || msg.Subject != audit.Subject(key) {
				continue
			}
			var rec audit.RunRecord
			if json.Unmarshal(msg.Data, &rec) != nil {
				continue
			}
			if rec.Run == runID {
				if rec.TenantKey != key {
					t.Errorf("audit record for %s carries tenant key %q, want %q", runID, rec.TenantKey, key)
				}
				return rec, msg.Subject
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for the audit record of %s: %v", runID, ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatalf("the run %s published no audit record on %s", runID, audit.Subject(key))
	return audit.RunRecord{}, ""
}

// waitRunRefusal waits for runID to end in RUN_ERROR and returns that event.
func (w *e2eWorld) waitRunRefusal(ctx context.Context, t *testing.T, runID string) events.Event {
	t.Helper()
	deadline := time.Now().Add(e2eRunDeadline)
	for {
		var out agent.RunOutput
		err := w.ing.WorkflowOutput(ctx, "Run", runID, &out)
		if err == nil {
			t.Fatalf("run %s succeeded, want an operator-stop refusal", runID)
		}
		var httpErr *restatex.HTTPError
		if !errors.As(err, &httpErr) {
			t.Fatalf("WorkflowOutput(%s): %v", runID, err)
		}
		notReady := httpErr.Status == 470 ||
			(httpErr.Status == http.StatusNotFound && strings.Contains(httpErr.Debug(), "invocation not found"))
		if !notReady {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("run %s did not finish: %v", runID, err)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for run %s to be refused: %v", runID, ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}

	ch, err := events.Replay(ctx, w.js, runID, 0)
	if err != nil {
		t.Fatalf("Replay(%s): %v", runID, err)
	}
	var last events.Event
	for e := range ch {
		last = e
	}
	if last.Type != events.RunError {
		t.Fatalf("run %s last event = %q, want %s", runID, last.Type, events.RunError)
	}
	return last
}

// requireRunNotFound asserts err is the gateway's NotFound for an absent or
// other-issuer run. When want is non-nil it also asserts the two answers are
// identical.
func requireRunNotFound(t *testing.T, what string, got, want error) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: got nil, want run not found", what)
	}
	if code := connect.CodeOf(got); code != connect.CodeNotFound {
		t.Fatalf("%s: code = %v, want NotFound (err: %v)", what, code, got)
	}
	var ge *connect.Error
	if !errors.As(got, &ge) {
		t.Fatalf("%s: error type = %T, want *connect.Error", what, got)
	}
	if want == nil {
		if ge.Message() != "run not found" {
			t.Fatalf("%s: message = %q, want \"run not found\"", what, ge.Message())
		}
		return
	}
	var we *connect.Error
	if !errors.As(want, &we) {
		t.Fatalf("%s: comparison error type = %T, want *connect.Error", what, want)
	}
	if ge.Code() != we.Code() || ge.Message() != we.Message() {
		t.Fatalf("%s = (%v, %q), want (%v, %q)", what, ge.Code(), ge.Message(), we.Code(), we.Message())
	}
}

// TestTenantIsolationEndToEnd proves two apps with the same raw tenant id never
// share data: issuer A (the fake App) and issuer B (the dev run-token issuer)
// use the same thread id and raw tenant, yet get separate runs, workspace
// buckets, KEKs, audit subjects and controls, and issuer B cannot reach issuer
// A's run through any run API.
func TestTenantIsolationEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("the end-to-end isolation proof needs Docker for Restate")
	}

	exp := tracetest.NewInMemoryExporter()
	t.Cleanup(telemetry.InstallTestExporter(exp))
	collectMetrics, restoreMetrics := telemetry.InstallTestMetricReader()
	t.Cleanup(restoreMetrics)

	var logs logBuffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(telemetry.NewLogHandler(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })

	w := startE2EWorld(t)
	// Issuer B is also an App in this proof, so Approve can be exercised with a
	// signed app_approval command from issuer B against issuer A's run.
	appB := appfake.Start(t, appfake.Options{Iss: authtest.DefaultIssuer, DeploymentID: e2eDeployment})
	regPath := filepath.Join(t.TempDir(), "issuers.yaml")
	regDoc := fmt.Sprintf("deployment_id: %q\nissuers:\n  - iss: %q\n    name: app-a\n    jwks_url: %q\n    dev: true\n    capabilities:\n      context:\n        endpoint: %q\n        audience: kin-skills\n      signals:\n        endpoint: %q\n        audience: signals-aud\n      landing:\n        endpoint: %q\n        audience: landing-aud\n  - iss: %q\n    name: app-b\n    jwks_url: %q\n    dev: true\n",
		e2eDeployment, e2eIss, w.app.JWKSURL(), w.app.Endpoint(), w.app.Endpoint(), w.app.Endpoint(),
		authtest.DefaultIssuer, appB.JWKSURL())
	if err := os.WriteFile(regPath, []byte(regDoc), 0o600); err != nil {
		t.Fatalf("write issuers: %v", err)
	}
	combinedReg, err := appauth.LoadIssuers(regPath, false)
	if err != nil {
		t.Fatalf("load issuers: %v", err)
	}
	gw := w.gateway(t)
	// A second replica of the same deployment accepts signed approval commands
	// from issuer B too, without turning issuer B's run tokens into App message
	// tokens on the main gateway.
	approveGW := startE2EGateway(t, apigw.Config{
		DevAuth:      true,
		JWKSURL:      w.devJWKSURL,
		Issuer:       authtest.DefaultIssuer,
		App:          combinedReg,
		DeploymentID: e2eDeployment,
		AppSigner:    w.signer,
		Replay:       w.replay,
		Keys:         w.keys,
	}, w.js, &w.ing)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	keyA := tenancy.KeyFor(e2eIss, isoTenant)
	keyB := tenancy.KeyFor(authtest.DefaultIssuer, isoTenant)
	if keyA == keyB {
		t.Fatalf("two issuers for the same tenant share key %q", keyA)
	}
	appInternal := appauth.InternalThreadID(e2eIss, isoThread)

	// 1. App creates the shared raw thread under (issuer A, raw tenant).
	rawSettings := w.app.SignSettings(isoAppSettings(1, 5))
	w.app.SetSettings(isoThread, rawSettings)
	if _, err := gw.app.CreateThread(ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{
		Settings: rawSettings,
	})); err != nil {
		t.Fatalf("CreateThread: %v", err)
	}

	// 2. Issuer A sends a message with a dev file and gets its own run.
	devA, entryA := devInput(t, "a.txt", "issuer A only", "internal", nil)
	w.llm.script(func(int) []string { return e2eText("A done") })
	sentA, err := gw.threads.SendMessage(ctx, appSendRequest(
		w.appToken(inputsDigest(t, entryA), messagesDigestOf(t, []*v1.Message{{Id: "a1", Role: "user", Content: "from A"}})),
		&v1.SendMessageRequest{
			ThreadId: isoThread,
			Messages: []*v1.Message{{Id: "a1", Role: "user", Content: "from A"}},
			DevFiles: []*v1.DevFile{devA},
		}))
	if err != nil {
		t.Fatalf("issuer A SendMessage: %v", err)
	}
	runA := sentA.Msg.GetRunId()
	if out := w.runOutput(ctx, t, runA); out.Final != "A done" {
		t.Fatalf("issuer A run final = %q, want %q", out.Final, "A done")
	}

	// 3. Issuer B sends a message with a dev file and gets its own run.
	devB, _ := devInput(t, "b.txt", "issuer B only", "internal", nil)
	w.llm.script(func(int) []string { return e2eText("B done") })
	sentB, err := gw.threads.SendMessage(ctx, withBearer(connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: isoThread,
		Messages: []*v1.Message{{Id: "b1", Role: "user", Content: "from B"}},
		DevFiles: []*v1.DevFile{devB},
	}), w.devToken(t)))
	if err != nil {
		t.Fatalf("issuer B SendMessage: %v", err)
	}
	runB := sentB.Msg.GetRunId()
	if runA == runB {
		t.Fatalf("both issuers got the same run id %q", runA)
	}
	if out := w.runOutput(ctx, t, runB); out.Final != "B done" {
		t.Fatalf("issuer B run final = %q, want %q", out.Final, "B done")
	}

	// 4. Each issuer has its own workspace bucket and KEK.
	lister := w.js.ObjectStoreNames(ctx)
	buckets := make(map[string]bool)
	for name := range lister.Name() {
		buckets[name] = true
	}
	if err := lister.Error(); err != nil {
		t.Fatalf("list object stores: %v", err)
	}
	wantBucketA := "ws-" + keyA.String()
	wantBucketB := "ws-" + keyB.String()
	if !buckets[wantBucketA] {
		t.Errorf("object stores %v lack issuer A's bucket %q", buckets, wantBucketA)
	}
	if !buckets[wantBucketB] {
		t.Errorf("object stores %v lack issuer B's bucket %q", buckets, wantBucketB)
	}

	kekA, kekB := natsx.WorkspaceKEKID(keyA), natsx.WorkspaceKEKID(keyB)
	if kekA == kekB {
		t.Fatalf("both issuers share KEK id %q", kekA)
	}
	keks, ok := w.keys.(keyring.KEKVersionLister)
	if !ok {
		t.Fatalf("key manager %T does not list KEK versions", w.keys)
	}
	for _, id := range []keyring.KEKID{kekA, kekB} {
		if _, err := keks.CurrentKEKVersion(ctx, id); err != nil {
			t.Errorf("KEK %s was not created: %v", id, err)
		}
	}

	// 5. Audit records for the two runs land on two different subjects.
	recA, subjA := waitIsoAuditRecord(ctx, t, w.js, keyA, runA)
	recB, subjB := waitIsoAuditRecord(ctx, t, w.js, keyB, runB)
	if subjA == subjB {
		t.Fatalf("both issuers share audit subject %q", subjA)
	}
	if recA.TenantKey != keyA {
		t.Errorf("issuer A audit tenant key = %q, want %q", recA.TenantKey, keyA)
	}
	if recB.TenantKey != keyB {
		t.Errorf("issuer B audit tenant key = %q, want %q", recB.TenantKey, keyB)
	}

	// 6. Issuer B cannot watch, cancel or approve issuer A's run, or read its
	// artifact: every answer is the same NotFound as for an absent run.
	storeA, err := natsx.WorkspaceBucket(ctx, w.js, keyA, w.keys)
	if err != nil {
		t.Fatalf("open issuer A workspace: %v", err)
	}
	artifactPath := "out/a.txt"
	artifactObject := natsx.ArtifactKey(appInternal, runA, artifactPath)
	if _, err := storeA.Put(ctx, keyA, appInternal, artifactObject, strings.NewReader("issuer A artifact")); err != nil {
		t.Fatalf("seed issuer A artifact: %v", err)
	}
	if _, err := storeA.Stat(ctx, keyA, appInternal, artifactObject); err != nil {
		t.Fatalf("issuer A artifact is missing: %v", err)
	}

	cancelRun := func(runID string) error {
		_, err := gw.runs.CancelRun(ctx, withBearer(connect.NewRequest(&v1.CancelRunRequest{RunId: runID}), w.devToken(t)))
		return err
	}
	isolatedApproveSeq := 0
	approve := func(runID string) error {
		isolatedApproveSeq++
		now := time.Now()
		actionHash, err := appauth.ActionHash("write_note", json.RawMessage(`{"title":"test"}`))
		if err != nil {
			return err
		}
		raw := appB.SignApproval(map[string]any{
			"tenant": isoTenant, "thread": isoThread, "mjti": "mjti-iso",
			"run": runID, "approval": "aw1", "action_hash": actionHash,
			"approver": "idn_approver_0000000000000001", "decision": "approve", "confirmation": "",
			"jti": fmt.Sprintf("cmd-iso-%d-%d", now.UnixNano(), isolatedApproveSeq),
			"iat": now.Unix(), "exp": now.Unix() + 300,
		})
		_, err = approveGW.runs.Approve(ctx, connect.NewRequest(&v1.ApproveRequest{
			RunId: runID, ApprovalId: "aw1", Approved: true, AppApproval: raw,
		}))
		return err
	}
	getArtifact := func(runID string) error {
		stream, err := gw.threads.GetArtifact(ctx, withBearer(connect.NewRequest(&v1.GetArtifactRequest{
			ThreadId: isoThread, RunId: runID, Path: artifactPath,
		}), w.devToken(t)))
		if err == nil {
			for stream.Receive() {
			}
			err = stream.Err()
		}
		return err
	}
	watchSeq := 0
	watchRun := func(runID string) error {
		watchSeq++
		now := time.Now()
		raw := appB.SignWatch(appauth.WatchToken{
			Iss:    authtest.DefaultIssuer,
			Tenant: isoTenant,
			Run:    runID,
			JTI:    fmt.Sprintf("watch-iso-%d-%d", now.UnixNano(), watchSeq),
			IAT:    now.Unix(),
			EXP:    now.Unix() + 60,
		})
		stream, err := approveGW.runs.WatchRun(ctx, withBearer(connect.NewRequest(&v1.WatchRunRequest{RunId: runID}), raw))
		if err == nil {
			for stream.Receive() {
			}
			err = stream.Err()
		}
		return err
	}

	absentCancel := cancelRun("r404")
	absentApprove := approve("r404")
	absentGetArtifact := getArtifact("r404")
	requireRunNotFound(t, "CancelRun absent", absentCancel, nil)
	requireRunNotFound(t, "Approve absent", absentApprove, nil)
	requireRunNotFound(t, "GetArtifact absent", absentGetArtifact, nil)

	requireRunNotFound(t, "WatchRun issuer A run by issuer B", watchRun(runA), nil)
	requireRunNotFound(t, "CancelRun issuer A run by issuer B", cancelRun(runA), absentCancel)
	requireRunNotFound(t, "Approve issuer A run by issuer B", approve(runA), absentApprove)
	requireRunNotFound(t, "GetArtifact issuer A run by issuer B", getArtifact(runA), absentGetArtifact)

	// An operator stop for issuer B leaves issuer A running. The stop goes
	// through ops.v1: the run-token roles no longer reach a switch (S-2).
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseRun := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseRun)
	w.llm.script(func(call int) []string {
		if call == 1 {
			entered <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
			}
			return e2eToolCall("noop")
		}
		return e2eText("A survived")
	})
	sentA2, err := gw.threads.SendMessage(ctx, appSendRequest(
		w.appToken("", messagesDigestOf(t, []*v1.Message{{Id: "a2", Role: "user", Content: "keep running"}})),
		&v1.SendMessageRequest{
			ThreadId: isoThread,
			Messages: []*v1.Message{{Id: "a2", Role: "user", Content: "keep running"}},
		}))
	if err != nil {
		t.Fatalf("issuer A second SendMessage: %v", err)
	}
	runA2 := sentA2.Msg.GetRunId()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatalf("issuer A's second run never reached its model call: %v", ctx.Err())
	}

	if _, err := gw.ops.Stop(ctx, connect.NewRequest(&opsv1.StopRequest{
		Kind: "runs", Tenant: isoTenant, Issuer: authtest.DefaultIssuer, Reason: "operator freeze B",
	})); err != nil {
		t.Fatalf("Stop for issuer B: %v", err)
	}
	waitDeadline := time.Now().Add(10 * time.Second)
	for {
		if _, stopped := w.ctl.Snapshot().RunsStopped(keyB, time.Now().UTC()); stopped {
			break
		}
		if time.Now().After(waitDeadline) {
			t.Fatal("controls watcher never saw the switch for issuer B")
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for the controls watcher: %v", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	releaseRun()
	if out := w.runOutput(ctx, t, runA2); out.Final != "A survived" {
		t.Fatalf("issuer A's run under issuer B's stop final = %q, want %q", out.Final, "A survived")
	}

	w.llm.script(func(int) []string {
		t.Error("the model was called for an issuer B run stopped by the operator")
		return e2eText("must not run")
	})
	sentB2, err := gw.threads.SendMessage(ctx, withBearer(connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: isoThread,
		Messages: []*v1.Message{{Id: "b2", Role: "user", Content: "stopped"}},
	}), w.devToken(t)))
	if err != nil {
		t.Fatalf("issuer B SendMessage after stop: %v", err)
	}
	refused := w.waitRunRefusal(ctx, t, sentB2.Msg.GetRunId())
	if !strings.Contains(string(refused.Payload), "runs are stopped for this tenant: operator freeze B") {
		t.Fatalf("issuer B's RUN_ERROR payload = %s, want the operator-stop reason", refused.Payload)
	}

	// 8. No span, log or metric carries the raw tenant, either tenant key or
	// issuer A's raw thread id.
	points := collectMetrics()
	assertNoTelemetryLeaks(t, exp, points, logs.String(), keyA.String(), keyB.String(), isoThread)
	assertRawTenantAbsent(ctx, t, w, exp, points, logs.String(), isoTenant)
}

// assertRawTenantAbsent checks every collected span, metric, log, stored run
// event and stored audit record for the raw tenant id, with no exceptions.
func assertRawTenantAbsent(ctx context.Context, t *testing.T, w *e2eWorld, exp *tracetest.InMemoryExporter, points []telemetry.TestMetricPoint, logText, tenant string) {
	t.Helper()
	check := func(where, text string) {
		if strings.Contains(text, tenant) {
			t.Errorf("%s carries the raw tenant %q: %q", where, tenant, text)
		}
	}
	for _, s := range exp.GetSpans() {
		check("span name", s.Name)
		for _, kv := range s.Attributes {
			check("span attribute "+string(kv.Key), kv.Value.String())
		}
		for _, ev := range s.Events {
			check("span event name", ev.Name)
			for _, kv := range ev.Attributes {
				check("span event attribute "+string(kv.Key), kv.Value.String())
			}
		}
		check("span status", s.Status.Description)
	}
	for _, p := range points {
		check("metric name", p.Name)
		for key, value := range p.Labels {
			check("metric label "+key, value)
		}
	}
	check("log capture", logText)

	for _, streamName := range []string{natsx.StreamRunEvents, natsx.StreamAuditEvents} {
		stream, err := w.js.Stream(ctx, streamName)
		if err != nil {
			t.Fatalf("Stream %s: %v", streamName, err)
		}
		info, err := stream.Info(ctx)
		if err != nil {
			t.Fatalf("%s info: %v", streamName, err)
		}
		for seq := uint64(1); seq <= info.State.LastSeq; seq++ {
			msg, err := stream.GetMsg(ctx, seq)
			if err != nil {
				t.Fatalf("%s message %d: %v", streamName, seq, err)
			}
			check(streamName+" subject", msg.Subject)
			for key, values := range msg.Header {
				for _, value := range values {
					check(streamName+" header "+key, value)
				}
			}
			check(streamName+" data", string(msg.Data))
		}
	}
}
