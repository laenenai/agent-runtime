package apigw_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/inputfetch"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/s3post"
	"github.com/laenenai/agent-runtime/internal/sandbox/bridge"
	"github.com/laenenai/agent-runtime/internal/sandbox/node"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// inputRun is one real gateway, Restate server and local sandbox driven by the
// tests that need to observe what an intake actually staged.
type inputRun struct {
	js      jetstream.JetStream
	ing     restatex.Ingress
	clients clients
	base    string
	// sendSeq keeps every minted message token's jti unique: the gateway
	// records each jti it accepts.
	sendSeq int
}

// startInputRun starts the full path: a real apigw, a real Restate container
// and a local sandbox backend whose workspace directory the test can read. The
// app path needs the thread to exist, so the run signs and creates tenant t1's
// thread s1 the way its App does.
func startInputRun(t *testing.T, inputs *inputfetch.Fetcher) *inputRun {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)

	llmSrv := inputTextLLM(t)
	nc, js := testenv.NATS(t)
	keys := testenv.Keys(t)
	w := &agent.RunWorkflow{
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		Image:    "base",
		MaxSteps: 2,
		Registry: tools.NewRegistry(append(tools.Builtins(), tools.SandboxTools()...)...),
		Pub:      events.NewPublisher(js),
		Audit:    js,
		Keys:     keys,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&agent.ThreadGate{Callers: callerauthtest.Verifier()}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: keys}),
		sandboxGate(),
	)

	base := t.TempDir()
	startInputDaemon(ctx, t, nc, js, node.Config{NodeID: "n1", Capacity: 2}, node.NewLocalManager(base))
	waitInputNode(ctx, t, js, "n1")
	startInputBridge(ctx, t, js, nc, bridgeIngress(&ing), events.NewPublisher(js))

	c := newClients(t, apigw.Config{Inputs: inputs, Keys: keys}, js, &ing)
	r := &inputRun{js: js, ing: ing, clients: c, base: base}
	r.seedThread(ctx, t)
	return r
}

// seedThread signs the settings document for tenant t1's thread s1, publishes
// it where the App serves GetThreadSettings, and creates the thread, so the
// app SendMessage path finds a verified document at version 1.
func (r *inputRun) seedThread(ctx context.Context, t *testing.T) {
	t.Helper()
	settings := storedSettings("t1", "s1", 1, labels.Label{Level: "public", Compartments: []string{}})
	settings.Iss = authtest.DefaultIssuer
	settings.Aud = "agent-runtime:test"
	raw := r.clients.fake.SignSettings(settings)
	r.clients.fake.SetSettings("s1", raw)
	if _, err := r.clients.app.CreateThread(ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{Settings: raw})); err != nil {
		t.Fatalf("CreateThread: %v", err)
	}
}

// internalThreadID is the derived internal id the runtime keys tenant t1's
// thread s1 under: staged uploads and the sandbox both name it.
func (r *inputRun) internalThreadID() string {
	return appauth.InternalThreadID(authtest.DefaultIssuer, "s1")
}

// send starts one run through the app path for tenant t1 on thread s1. The
// message token commits to the manifest the request's input files recompute
// and to the messages digest.
func (r *inputRun) send(ctx context.Context, t *testing.T, files []*v1.InputFile, msgs ...*v1.Message) (*threadsv1.SendMessageResponse, error) {
	t.Helper()
	entries := make([]appauth.InputEntry, 0, len(files))
	for _, file := range files {
		label, err := labels.Parse(file.GetLevel(), file.GetCompartments())
		if err != nil {
			t.Fatalf("test label: %v", err)
		}
		entries = append(entries, appauth.InputEntry{
			Set: "input", Name: file.GetName(), SHA256: file.GetSha256(), Label: label,
		})
	}
	inputs := ""
	if len(entries) > 0 {
		inputs = inputsDigest(t, entries...)
	}
	r.sendSeq++
	now := time.Now()
	token := r.clients.fake.SignMessage(appauth.MessageToken{
		Iss:             authtest.DefaultIssuer,
		Sub:             "u1",
		Tenant:          "t1",
		Thread:          "s1",
		SettingsVersion: 1,
		Inputs:          inputs,
		Messages:        messagesDigestOf(t, msgs),
		JTI:             fmt.Sprintf("jti-input-%d-%d", now.UnixNano(), r.sendSeq),
		IAT:             now.Unix(),
		EXP:             now.Unix() + 900,
	})
	res, err := r.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId:   "s1",
		Messages:   msgs,
		InputFiles: files,
	}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// waitFinished replays the run until its terminal event and fails on RUN_ERROR.
func (r *inputRun) waitFinished(ctx context.Context, t *testing.T, runID string) {
	t.Helper()
	ch, err := events.Replay(ctx, r.js, runID, 0)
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

// TestSendMessageStagesInputFiles is the intake path end to end: two presigned
// SeaweedFS GET URLs are fetched, sealed and staged, and the sandbox sees both
// files byte for byte at /workspace/<name>.
func TestSendMessageStagesInputFiles(t *testing.T) {
	if testing.Short() {
		t.Skip("input intake needs Docker for Restate and SeaweedFS")
	}
	sw := testenv.StartSeaweedFS(t)
	storage := s3post.Config{
		Endpoint:  sw.S3URL,
		Bucket:    sw.Bucket,
		AccessKey: sw.AccessKey,
		SecretKey: sw.SecretKey,
	}
	endpoint, err := url.Parse(sw.S3URL)
	if err != nil {
		t.Fatalf("parse SeaweedFS URL: %v", err)
	}

	want := map[string][]byte{
		"alpha.txt": []byte("the first input\n"),
		"beta.csv":  []byte("region,amount\nnorth,1\n"),
	}
	for name, body := range want {
		uploadS3Input(t, storage, "inputs/s1/${filename}", name, body)
	}
	link := func(name string) string {
		t.Helper()
		got, err := s3post.PresignGet(storage, "inputs/s1/"+name, 5*time.Minute, time.Now())
		if err != nil {
			t.Fatalf("PresignGet %q: %v", name, err)
		}
		return got
	}

	inputs := inputfetch.New(inputfetch.Config{
		AllowedHosts: []string{endpoint.Hostname()},
		AllowPrivate: true,
		Timeout:      30 * time.Second,
	})
	run := startInputRun(t, inputs)

	shaOf := func(body []byte) string {
		sum := sha256.Sum256(body)
		return hex.EncodeToString(sum[:])
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	res, err := run.send(ctx, t, []*v1.InputFile{
		{Name: "alpha.txt", Url: link("alpha.txt"), Sha256: shaOf(want["alpha.txt"]), Level: "public"},
		{Name: "beta.csv", Url: link("beta.csv"), Sha256: shaOf(want["beta.csv"]), Level: "public"},
	}, userMessages("read both files")...)
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	run.waitFinished(ctx, t, res.GetRunId())

	sid := session.SandboxID(tenancy.KeyFor(authtest.DefaultIssuer, "t1"), run.internalThreadID())
	if sid == "" {
		t.Fatal("sandbox ID is empty")
	}
	for name, body := range want {
		got, err := os.ReadFile(filepath.Join(run.base, sid, name)) // #nosec G304 -- t.TempDir and a validated session ID.
		if err != nil {
			t.Fatalf("read /workspace/%s: %v", name, err)
		}
		if !bytes.Equal(got, body) {
			t.Errorf("/workspace/%s = %q, want %q", name, got, body)
		}
	}

	store, err := natsx.WorkspaceBucket(ctx, run.js, testTenantKey("t1"), testenv.Keys(t))
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}
	infos, err := store.List(ctx, testTenantKey("t1"))
	if err != nil {
		t.Fatalf("list the workspace: %v", err)
	}
	uploads := "uploads/" + run.internalThreadID() + "/"
	staged := map[string]bool{}
	for _, info := range infos {
		if strings.HasPrefix(info.Name, uploads) {
			staged[filepath.Base(info.Name)] = true
		}
	}
	for name := range want {
		if !staged[name] {
			t.Errorf("no object under %s is named %q; staged = %v", uploads, name, staged)
		}
	}
}

// TestInputURLNeverLeaks pins the central secret invariant: a URL with a
// marker in its query appears in no log line, run event, audit record, Connect
// error or Restate state, after a successful intake and after a refused one.
func TestInputURLNeverLeaks(t *testing.T) {
	if testing.Short() {
		t.Skip("input intake needs Docker for Restate")
	}
	const marker = "SECRETMARKER-4f6c"

	var logs logBuffer
	previous := captureLogs(&logs)
	t.Cleanup(func() { restoreLogs(previous) })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/refused") {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte("the fetched body\n"))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse input server URL: %v", err)
	}
	inputs := inputfetch.New(inputfetch.Config{
		AllowedHosts: []string{u.Hostname()},
		AllowPrivate: true,
	})
	run := startInputRun(t, inputs)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	okSHA := func() string {
		sum := sha256.Sum256([]byte("the fetched body\n"))
		return hex.EncodeToString(sum[:])
	}()
	res, err := run.send(ctx, t, []*v1.InputFile{{
		Name: "ok.txt", Url: srv.URL + "/ok.txt?token=" + marker, Sha256: okSHA, Level: "public",
	}}, userMessages("read it")...)
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	run.waitFinished(ctx, t, res.GetRunId())

	_, sendErr := run.send(ctx, t, []*v1.InputFile{{
		Name: "bad.txt", Url: srv.URL + "/refused?token=" + marker, Sha256: okSHA, Level: "public",
	}}, userMessages("read the refused one")...)
	if got := connect.CodeOf(sendErr); got != connect.CodeFailedPrecondition {
		t.Fatalf("refused input code = %v, want FailedPrecondition (err: %v)", got, sendErr)
	}
	if sendErr == nil {
		t.Fatal("the refused input started a run")
	}
	for _, text := range []string{sendErr.Error(), fmt.Sprintf("%+v", sendErr)} {
		if strings.Contains(text, marker) || strings.Contains(text, u.Hostname()) {
			t.Errorf("the Connect error leaks the URL: %s", text)
		}
	}

	forbidden := []string{marker, "token=", u.Hostname()}
	assertNoMarker := func(where, text string) {
		t.Helper()
		for _, want := range forbidden {
			if strings.Contains(text, want) {
				t.Errorf("%s contains %q: %s", where, want, text)
			}
		}
	}

	assertNoMarker("the captured log", logs.String())

	for _, tc := range []struct {
		name   string
		stream string
	}{
		{"RUN_EVENTS", natsx.StreamRunEvents},
		{"AUDIT_EVENTS", natsx.StreamAuditEvents},
	} {
		stream, err := run.js.Stream(ctx, tc.stream)
		if err != nil {
			t.Fatalf("%s stream: %v", tc.stream, err)
		}
		info, err := stream.Info(ctx)
		if err != nil {
			t.Fatalf("%s info: %v", tc.stream, err)
		}
		for seq := uint64(1); seq <= info.State.LastSeq; seq++ {
			msg, err := stream.GetMsg(ctx, seq)
			if err != nil {
				continue
			}
			assertNoMarker(tc.name+" message", string(msg.Data))
		}
	}

	rows := testenv.RestateQuery(t, run.ing,
		"select service_name, service_key, key, value_utf8 from state where service_name in ('Thread', 'Run')")
	if len(rows) == 0 {
		t.Fatal("Restate holds no Thread or Run state: the query cannot prove anything")
	}
	encoded, err := json.Marshal(rows)
	if err != nil {
		t.Fatalf("encode Restate state rows: %v", err)
	}
	assertNoMarker("Restate state", string(encoded))

	journal := testenv.RestateQuery(t, run.ing,
		"select target_service_name, entry_type, name, entry_json from sys_journal j join sys_invocation i on j.id = i.id")
	if len(journal) == 0 {
		t.Fatal("Restate holds no journal entries: the query cannot prove anything")
	}
	// entry_json carries payloads as JSON byte arrays; decode them to text so
	// a marker inside a journaled payload is visible to the check.
	var text strings.Builder
	for _, row := range journal {
		raw, _ := row["entry_json"].(string)
		var entry any
		if err := json.Unmarshal([]byte(raw), &entry); err != nil {
			t.Fatalf("decode journal entry %q: %v", raw, err)
		}
		journalText(&text, entry)
		text.WriteByte('\n')
	}
	if !strings.Contains(text.String(), "read it") {
		t.Fatal("the decoded journal does not hold the user message: the payload decoding is wrong")
	}
	assertNoMarker("Restate journal", text.String())
}

// journalText writes every string in v to b, decoding arrays of byte values
// (how Restate's entry_json renders payloads) as text.
func journalText(b *strings.Builder, v any) {
	switch x := v.(type) {
	case string:
		b.WriteString(x)
		b.WriteByte(' ')
	case map[string]any:
		for k, e := range x {
			b.WriteString(k)
			b.WriteByte(' ')
			journalText(b, e)
		}
	case []any:
		raw := make([]byte, 0, len(x))
		for _, e := range x {
			n, ok := e.(float64)
			if !ok || n < 0 || n > 255 || n != float64(int(n)) {
				raw = nil
				break
			}
			raw = append(raw, byte(n))
		}
		if raw != nil && len(raw) == len(x) {
			b.Write(raw)
			b.WriteByte(' ')
			return
		}
		for _, e := range x {
			journalText(b, e)
		}
	}
}

// inputTextLLM answers a fresh conversation with one bash call, so the run
// acquires a sandbox and the staged inputs land in its workspace, and answers
// a conversation that ends in a tool result with a plain final answer.
func inputTextLLM(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		var body struct {
			Messages []struct {
				Role string `json:"role"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		if n := len(body.Messages); n > 0 && body.Messages[n-1].Role == "tool" {
			_, _ = io.WriteString(w,
				"data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"ok\"}}]}\n\n"+
					"data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n"+
					"data: [DONE]\n\n")
			return
		}
		_, _ = io.WriteString(w,
			"data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"code\\\":\\\"ls\\\"}\"}}]}}]}\n\n"+
				"data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n"+
				"data: [DONE]\n\n")
	}))
	t.Cleanup(srv.Close)
	return srv
}

// uploadS3Input posts one object through a signed upload policy, exactly as the
// dev issuer does.
func uploadS3Input(t *testing.T, cfg s3post.Config, keyTemplate, name string, body []byte) {
	t.Helper()
	policy, err := s3post.Sign(cfg, keyTemplate, 10<<20, time.Minute, time.Now())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for field, value := range policy.Fields {
		if err := w.WriteField(field, value); err != nil {
			t.Fatalf("write field %q: %v", field, err)
		}
	}
	part, err := w.CreateFormFile("file", name)
	if err != nil {
		t.Fatalf("create form file: %v", err)
	}
	if _, err := part.Write(body); err != nil {
		t.Fatalf("write body: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, policy.URL, &buf)
	if err != nil {
		t.Fatalf("build upload: %v", err)
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		resp, _ := io.ReadAll(io.LimitReader(res.Body, 4<<10))
		t.Fatalf("upload %q status = %d: %s", name, res.StatusCode, resp)
	}
}

// bridgeIngress is the bridge's production Ingress over ing, signed with the
// bridge's caller key, as cmd/bridge runs it.
func bridgeIngress(ing *restatex.Ingress) bridge.Ingress {
	c := *ing
	c.Caller = callerauthtest.Signer(callerauth.RoleBridge)
	return bridge.RestateIngress{Ingress: &c}
}

// sandboxGate is SandboxGate over the test caller registry: the bridge
// delivers results and the in-flight stopper stops commands through it.
func sandboxGate() restate.ServiceDefinition {
	return session.GateDefinition(&session.Gate{Callers: callerauthtest.Verifier()})
}

func startInputDaemon(ctx context.Context, t *testing.T, nc *nats.Conn, js jetstream.JetStream, cfg node.Config, vms node.VMManager) {
	t.Helper()
	d := node.New(cfg, nc, js, vms)
	dctx, dcancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- d.Run(dctx) }()
	t.Cleanup(func() {
		dcancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("sandboxd stopped: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("sandboxd did not stop")
		}
	})
}

func startInputBridge(ctx context.Context, t *testing.T, js jetstream.JetStream, nc *nats.Conn, ing bridge.Ingress, pub events.Publisher) {
	t.Helper()
	b := bridge.New(js, nc, ing, pub)
	bctx, bcancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- b.Run(bctx) }()
	t.Cleanup(func() {
		bcancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("bridge stopped: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("bridge did not stop")
		}
	})
}

func waitInputNode(ctx context.Context, t *testing.T, js jetstream.JetStream, nodeID string) {
	t.Helper()
	kv, err := js.KeyValue(ctx, natsx.KVSandboxNodes)
	if err != nil {
		t.Fatalf("sandbox_nodes: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := kv.Get(ctx, nodeID); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("node %s never published a heartbeat", nodeID)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for node %s: %v", nodeID, ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// logBuffer is a slog destination safe to read while the runtime writes.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// captureLogs points slog at dst for the duration of a test's assertions.
func captureLogs(dst io.Writer) *slog.Logger {
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(dst, &slog.HandlerOptions{Level: slog.LevelDebug})))
	return previous
}

// restoreLogs puts the process logger back as the test found it.
func restoreLogs(previous *slog.Logger) {
	slog.SetDefault(previous)
}
