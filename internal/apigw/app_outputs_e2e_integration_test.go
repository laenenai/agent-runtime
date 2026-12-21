package apigw_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"
	"google.golang.org/protobuf/types/known/timestamppb"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/outputgrant"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/sandbox/node"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/toolauth"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// fakeOutputStorage is the app's bucket stand-in: it accepts the multipart POST
// the uploader sends and records the object, its form fields and the file.
type fakeOutputStorage struct {
	mu       sync.Mutex
	objects  map[string][]byte
	fields   map[string]string
	requests int
}

func (f *fakeOutputStorage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<20)
	if err := r.ParseMultipartForm(16 << 20); err != nil { // #nosec G120 -- the test's own storage stand-in bounds the body above.
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "missing file", http.StatusBadRequest)
		return
	}
	defer func() { _ = file.Close() }()
	body, err := io.ReadAll(file)
	if err != nil {
		http.Error(w, "read file", http.StatusBadRequest)
		return
	}
	fields := map[string]string{}
	for name, values := range r.MultipartForm.Value {
		if len(values) > 0 {
			fields[name] = values[0]
		}
	}
	key := fields["key"]
	if key == "" {
		key = header.Filename
	}
	f.mu.Lock()
	f.objects[key] = body
	f.fields = fields
	f.requests++
	f.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (f *fakeOutputStorage) snapshot() (map[string][]byte, map[string]string, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	objects := make(map[string][]byte, len(f.objects))
	for k, v := range f.objects {
		objects[k] = append([]byte(nil), v...)
	}
	fields := make(map[string]string, len(f.fields))
	for k, v := range f.fields {
		fields[k] = v
	}
	return objects, fields, f.requests
}

// outputToolCall renders one OpenAI-compatible tool-call chunk pair.
func outputToolCall(name string, args any) []string {
	raw, _ := json.Marshal(args)
	return []string{
		fmt.Sprintf(`{"choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":%q,"arguments":%q}}]}}]}`,
			name, string(raw)),
		`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
	}
}

// outputWorld is the app path wired to a real Restate, local sandbox and
// gateway for the output-grant end-to-end tests.
type outputWorld struct {
	app   *appfake.App
	gw    e2eGateway
	ing   restatex.Ingress
	js    jetstream.JetStream
	model *e2eLLM
}

// startOutputWorld starts the full app path with the output uploader wired in.
func startOutputWorld(t *testing.T, grants *outputgrant.Uploader) *outputWorld {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate runtime key: %v", err)
	}
	signer := toolauth.NewSigner(priv, "runtime-output-e2e")
	runtimeJWKS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(signer.JWKS())
	}))
	t.Cleanup(runtimeJWKS.Close)

	app := appfake.Start(t, appfake.Options{
		Iss:            e2eIss,
		DeploymentID:   e2eDeployment,
		RuntimeJWKSURL: runtimeJWKS.URL,
	})
	registry := e2eRegistry(t, app, e2eDeployment)
	model, llmSrv := newE2ELLM(t)
	model.script(func(call int) []string {
		switch call {
		case 1:
			return outputToolCall("bash", map[string]string{"code": "printf 'report\\n' > out.txt"})
		case 2:
			return outputToolCall("export_artifact", map[string]string{"path": "out.txt"})
		default:
			return e2eText("exported")
		}
	})

	nc, js := testenv.NATS(t)
	keys := testenv.Keys(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)

	replay, err := authn.NewNATSReplayCache(ctx, js, 1)
	if err != nil {
		t.Fatalf("NewNATSReplayCache: %v", err)
	}
	// The run record is what an app watch token is checked against, so a
	// client can follow the run through WatchRun on the app path.
	records, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	run := &agent.RunWorkflow{
		Issuers:      anyIssuer{},
		LLM:          llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:        e2eModel,
		Models:       []string{e2eModel},
		Image:        "base",
		MaxSteps:     5,
		Registry:     tools.NewRegistry(append(tools.Builtins(), tools.SandboxTools()...)...),
		Outputs:      grants,
		Pub:          events.NewPublisher(js),
		Audit:        js,
		JS:           js,
		Keys:         keys,
		ModelClasses: map[string]string{e2eModel: agent.ModelClassLocal},
		Issuers:      registry,
		Records:      records,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(run),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&agent.ThreadGate{Callers: callerauthtest.Verifier()}),
		restate.Reflect(&agent.ThreadIndexObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: keys}),
		sandboxGate(),
	)

	base := t.TempDir()
	startInputDaemon(ctx, t, nc, js, node.Config{NodeID: "n1", Capacity: 2}, node.NewLocalManager(base))
	waitInputNode(ctx, t, js, "n1")
	startInputBridge(ctx, t, js, nc, bridgeIngress(&ing), events.NewPublisher(js))

	gw := startE2EGateway(t, apigw.Config{
		DevAuth:      true,
		App:          registry,
		DeploymentID: e2eDeployment,
		AppSigner:    signer,
		Replay:       replay,
		Keys:         keys,
		OutputGrants: grants,
	}, js, &ing)
	return &outputWorld{app: app, gw: gw, ing: ing, js: js, model: model}
}

// waitRunTerminal waits for a run's terminal event and fails on RUN_ERROR.
func waitRunTerminal(ctx context.Context, t *testing.T, js jetstream.JetStream, runID string) {
	t.Helper()
	ch, err := events.Replay(ctx, js, runID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	for e := range ch {
		if e.Type == events.RunError {
			t.Fatalf("run failed: %s", e.Payload)
		}
		if e.Terminal() {
			return
		}
	}
	t.Fatal("the run published no terminal event")
}

// TestGrantedExportLands (HIS-10) proves an app SendMessage carrying an
// output_grant bound by the token's outputs claim starts a run whose export is
// uploaded through the grant and reported, and the grant appears in no event,
// log or audit record.
func TestGrantedExportLands(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate and a local sandbox")
	}
	const (
		urlMarker   = "URL-SECRET-7f3a"
		policyValue = "POLICY-SECRET-91bc"
		sigValue    = "SIG-SECRET-5e2d"
	)
	var logs logBuffer
	previous := captureLogs(&logs)
	t.Cleanup(func() { restoreLogs(previous) })

	storage := &fakeOutputStorage{objects: map[string][]byte{}, fields: map[string]string{}}
	s3 := httptest.NewServer(storage)
	t.Cleanup(s3.Close)

	grants := outputgrant.NewUploader(outputgrant.Config{
		RequireEncryption: false,
		PlaintextTenants:  []string{e2eTenant},
		AllowedHosts:      []string{strings.TrimPrefix(s3.URL, "http://")},
		AllowPrivate:      true,
	})
	world := startOutputWorld(t, grants)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	rawSettings := world.app.SignSettings(e2eSettings(1, labels.Label{Level: "internal"}, 5))
	world.app.SetSettings(e2eThread, rawSettings)
	if _, err := world.gw.app.CreateThread(ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{
		Settings: rawSettings,
	})); err != nil {
		t.Fatalf("CreateThread: %v", err)
	}

	expires := time.Now().Add(time.Minute).UTC().Truncate(time.Second)
	grant := &threadsv1.OutputGrant{
		Url: s3.URL + "/app-artifacts?grant=" + urlMarker,
		Fields: []*threadsv1.FormField{
			{Name: "key", Value: "runs/r1/${filename}"},
			{Name: "policy", Value: policyValue},
			{Name: "x-amz-signature", Value: sigValue},
		},
		MaxBytes:  1 << 20,
		Expires:   timestamppb.New(expires),
		Recipient: "",
	}
	messages := []*v1.Message{{Id: "m1", Role: "user", Content: "export a report"}}
	now := time.Now()
	token := world.app.SignMessage(appauth.MessageToken{
		Iss:             e2eIss,
		Sub:             e2ePerson,
		Tenant:          e2eTenant,
		Thread:          e2eThread,
		SettingsVersion: 1,
		Messages:        messagesDigestOf(t, messages),
		Outputs:         outputsDigestOf(t, grant),
		JTI:             fmt.Sprintf("jti_out_%d", now.UnixNano()),
		IAT:             now.Unix(),
		EXP:             now.Unix() + 900,
	})
	res, err := world.gw.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId:    e2eThread,
		Messages:    messages,
		OutputGrant: grant,
	}))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	runID := res.Msg.GetRunId()
	waitRunTerminal(ctx, t, world.js, runID)

	// Replay every event: the export is reported and the grant is absent.
	ch, err := events.Replay(ctx, world.js, runID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	var (
		finishedPayload string
		eventText       strings.Builder
		announced       []outputgrant.Artifact
	)
	for e := range ch {
		eventText.Write(e.Payload)
		eventText.WriteByte('\n')
		switch e.Type {
		case events.RunFinished:
			finishedPayload = string(e.Payload)
		case events.Custom:
			var custom struct {
				Name      string                 `json:"name"`
				Artifacts []outputgrant.Artifact `json:"artifacts"`
			}
			if json.Unmarshal(e.Payload, &custom) == nil && custom.Name == "artifact.exported" {
				announced = custom.Artifacts
			}
		}
	}
	var final struct {
		Artifacts []outputgrant.Artifact `json:"artifacts"`
	}
	if err := json.Unmarshal([]byte(finishedPayload), &final); err != nil {
		t.Fatalf("decode RUN_FINISHED %q: %v", finishedPayload, err)
	}
	if len(final.Artifacts) != 1 {
		t.Fatalf("RUN_FINISHED artifacts = %+v, want one", final.Artifacts)
	}
	artifact := final.Artifacts[0]
	wantSum := sha256.Sum256([]byte("report\n"))
	if artifact.Key != "runs/r1/out.txt" || artifact.Name != "out.txt" ||
		artifact.Size != int64(len("report\n")) || artifact.Sha256 != hex.EncodeToString(wantSum[:]) {
		t.Errorf("artifact = %+v, want out.txt under runs/r1/out.txt with its plaintext hash", artifact)
	}
	if len(announced) != 1 || announced[0].Key != artifact.Key {
		t.Errorf("artifact.exported = %+v, want the same artifact", announced)
	}

	objects, fields, requests := storage.snapshot()
	if requests != 1 {
		t.Fatalf("storage requests = %d, want 1", requests)
	}
	if got := string(objects["runs/r1/out.txt"]); got != "report\n" {
		t.Errorf("stored object = %q, want %q", got, "report\n")
	}
	if fields["policy"] != policyValue || fields["x-amz-signature"] != sigValue {
		t.Errorf("storage form fields = %+v, want the grant's signed fields", fields)
	}

	// The grant is a bearer credential: no event, log line or audit record
	// may carry its URL or a signed field.
	forbidden := []string{urlMarker, policyValue, sigValue}
	assertNoGrant := func(where, text string) {
		t.Helper()
		for _, secret := range forbidden {
			if strings.Contains(text, secret) {
				t.Errorf("%s contains %q", where, secret)
			}
		}
	}
	assertNoGrant("run events", eventText.String())
	assertNoGrant("the captured log", logs.String())
	stream, err := world.js.Stream(ctx, natsx.StreamAuditEvents)
	if err != nil {
		t.Fatalf("AUDIT_EVENTS stream: %v", err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		t.Fatalf("AUDIT_EVENTS info: %v", err)
	}
	auditMessages := 0
	for seq := uint64(1); seq <= info.State.LastSeq; seq++ {
		msg, err := stream.GetMsg(ctx, seq)
		if err != nil {
			continue
		}
		auditMessages++
		assertNoGrant("audit record", string(msg.Data))
	}
	if auditMessages == 0 {
		t.Fatal("no audit record was written: the check proves nothing")
	}
}

// TestContinuationWithOutputGrant (HIS-9) proves a continuation carrying a
// bound output_grant passes the grant checks before the continuation path is
// reached. This fixture's app has no signals or landing, so it can never hold
// a run: the continuation path then answers continuation_expired.
func TestContinuationWithOutputGrant(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	f := newAppSendFixtureWithCapabilities(t, nil, stored, false, false, func(cfg *apigw.Config) {
		cfg.OutputGrants = testGrantUploader()
	})
	grant := testOutputGrant(t)
	token := f.messageWithDigests(
		"s1", "t1", 1, "",
		"sha256:f4c58647ca26dc59ce0cd08d2f55ecf9d9cff4cce9b050e98b7f641d3a16b822",
		outputsDigestOf(t, grant),
	)
	ctx, cancel := appTestContext(t)
	defer cancel()
	_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId: "s1",
		Continuation: &threadsv1.Continuation{
			PrevRunId:   "r0",
			AppApproval: "compact-app-approval-jws",
		},
		OutputGrant: grant,
	}))
	if code := connect.CodeOf(err); code != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "continuation_expired") {
		t.Fatalf("code = %v, want FailedPrecondition continuation_expired after the bound grant was accepted (err: %v)", code, err)
	}
	if f.sender.started() {
		t.Error("the run started from a continuation")
	}
}
