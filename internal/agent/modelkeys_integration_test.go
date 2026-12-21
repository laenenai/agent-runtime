package agent_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/modelkeys"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// The deployment key the workflow's client holds. Every assertion that the
// deployment key was never used looks for exactly this bearer value.
const deploymentKey = "deployment-key-fake"

// tagPattern is the contract's tenancy tag shape (MET-4).
var tagPattern = regexp.MustCompile(`^tm[1-9][0-9]*_[0-9a-f]{32}$`)

// keysBao is a fake OpenBao KV v2 server holding the model keys and the
// tenancy-tag secret, which a test can make fail.
type keysBao struct {
	mu      sync.Mutex
	secrets map[string]keysSecret
	fail    bool
	// failBody is the body a failing read answers with; a test puts a canary
	// in it to prove a response never reaches an error, log or event.
	failBody string
}

type keysSecret struct {
	value   string
	version int
}

func newKeysBao(t *testing.T) (*keysBao, *httptest.Server) {
	t.Helper()
	b := &keysBao{secrets: map[string]keysSecret{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()
		if r.Header.Get("X-Vault-Token") != "runtime-token" {
			http.Error(w, "permission denied", http.StatusForbidden)
			return
		}
		if b.fail {
			http.Error(w, b.failBody, http.StatusServiceUnavailable)
			return
		}
		parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/v1/"), "/data/", 2)
		if len(parts) != 2 {
			http.NotFound(w, r)
			return
		}
		sec, ok := b.secrets[parts[0]+"/"+parts[1]]
		if !ok {
			http.Error(w, `{"errors":[]}`, http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"data":     map[string]string{"key": sec.value},
			"metadata": map[string]any{"version": sec.version},
		}})
	}))
	t.Cleanup(srv.Close)
	return b, srv
}

func (b *keysBao) set(path, value string, version int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.secrets[path] = keysSecret{value: value, version: version}
}

func (b *keysBao) setFail(fail bool, body string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.fail, b.failBody = fail, body
}

// keysClock is the resolver's controllable clock.
type keysClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *keysClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *keysClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// litellmRequest is one request the recording LiteLLM received.
type litellmRequest struct {
	auth string
	body map[string]json.RawMessage
}

// keysLiteLLM answers every chat completion with a final text and keeps
// each request's Authorization header and JSON body.
type keysLiteLLM struct {
	mu   sync.Mutex
	reqs []litellmRequest
	// failStatus, when set, answers every request with that status and
	// failBody instead of a completion.
	failStatus int
	failBody   string
}

func newKeysLiteLLMServer(t *testing.T) (*keysLiteLLM, *httptest.Server) {
	t.Helper()
	rec := &keysLiteLLM{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var body map[string]json.RawMessage
		_ = json.Unmarshal(raw, &body)
		rec.mu.Lock()
		rec.reqs = append(rec.reqs, litellmRequest{auth: r.Header.Get("Authorization"), body: body})
		status, failBody := rec.failStatus, rec.failBody
		rec.mu.Unlock()
		if status != 0 {
			http.Error(w, failBody, status)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, withUsage(text("done"))...)
	}))
	t.Cleanup(srv.Close)
	return rec, srv
}

func (l *keysLiteLLM) requests() []litellmRequest {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]litellmRequest(nil), l.reqs...)
}

// keysHarness is one Restate endpoint running app runs against the recording
// LiteLLM, with the real modelkeys resolver reading the fake OpenBao.
type keysHarness struct {
	ing *restatex.Ingress
	js  jetstream.JetStream
	llm *keysLiteLLM
	bao *keysBao
	clk *keysClock
}

// newKeysHarness starts the endpoint. baoURL overrides the resolver's OpenBao
// address (an unreachable one, for example); empty uses the fake.
func newKeysHarness(t *testing.T, baoURL string) *keysHarness {
	t.Helper()
	return newKeysHarnessWith(t, baoURL, &appSettingsThread{})
}

// newKeysHarnessWith starts the endpoint with thread as the Thread object:
// appSettingsThread for app runs, agent.ThreadObject for the legacy path.
func newKeysHarnessWith(t *testing.T, baoURL string, thread any) *keysHarness {
	t.Helper()
	if testing.Short() {
		t.Skip("model key test needs Docker for Restate")
	}
	rec, llmSrv := newKeysLiteLLMServer(t)
	bao, baoSrv := newKeysBao(t)
	if baoURL == "" {
		baoURL = baoSrv.URL
	}
	clk := &keysClock{now: time.Unix(1_900_000_000, 0)}
	resolver, err := modelkeys.New(modelkeys.Config{Address: baoURL, Token: "runtime-token", Now: clk.Now})
	if err != nil {
		t.Fatalf("modelkeys.New: %v", err)
	}
	_, js := testenv.NATS(t)
	w := &agent.RunWorkflow{
		Issuers:      anyIssuer{},
		LLM:          llm.NewOpenAICompatible(llmSrv.URL, deploymentKey, nil),
		Model:        "test-model",
		Models:       []string{"test-model"},
		ModelClasses: map[string]string{"test-model": "local"},
		MaxSteps:     3,
		Registry:     tools.NewRegistry(),
		Pub:          events.NewPublisher(js),
		Audit:        js,
		ModelKeys:    resolver,
	}
	ing := testenv.RestateEndpoint(t, restate.Reflect(w), restate.Reflect(thread))
	return &keysHarness{ing: &ing, js: js, llm: rec, bao: bao, clk: clk}
}

// appNameOf builds the typed label the gateway copies from a loaded entry.
func appNameOf(t *testing.T, name string) telemetry.AppName {
	t.Helper()
	app, err := telemetry.NewAppName(name)
	if err != nil {
		t.Fatalf("NewAppName(%q): %v", name, err)
	}
	return app
}

// run starts one app run and waits for its output.
func (h *keysHarness) run(t *testing.T, runID, tenant string, app telemetry.AppName, keyRef string) agent.RunOutput {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	settings := appLimitSettings(tenant, "th-"+runID)
	in := appRunInput(settings, runID, time.Now().Unix())
	in.AppName = app
	in.LiteLLMKeyRef = keyRef
	var put agent.PutResult
	if err := h.ing.Call(ctx, "Thread", agent.ThreadKey(in.TenantKey, in.ThreadID), "PutSettings", settings, &put); err != nil {
		t.Fatalf("seed thread settings: %v", err)
	}
	if err := testenv.RelaySend(ctx, h.ing, testenv.RelayWorkflow, "Run", runID, "Run", in); err != nil {
		t.Fatalf("start run: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, h.ing, runID, &out); err != nil {
		t.Fatalf("WorkflowOutput(%s): %v", runID, err)
	}
	return out
}

// metadataOf decodes a request's metadata into its members.
func metadataOf(t *testing.T, r litellmRequest) map[string]string {
	t.Helper()
	raw, ok := r.body["metadata"]
	if !ok {
		t.Fatalf("request carries no metadata: %v", r.body)
	}
	var md map[string]string
	if err := json.Unmarshal(raw, &md); err != nil {
		t.Fatalf("metadata is not an object of strings: %s", raw)
	}
	return md
}

// expectedTag computes the tag independently of modelkeys (README §2.2).
func expectedTag(secret string, version int, app string, tk tenancy.Key) string {
	mac := hmac.New(sha256.New, []byte(secret))
	for _, part := range []string{"tenancy-metadata", app, tk.String()} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(part))) //nolint:gosec // short test strings
		mac.Write(n[:])
		mac.Write([]byte(part))
	}
	return fmt.Sprintf("tm%d_%s", version, hex.EncodeToString(mac.Sum(nil)[:16]))
}

const tagSecretPath = "runtime/telemetry/tenancy-tag" //nolint:gosec // an OpenBao path, not a credential

// TestModelCallUsesAppKey proves an app whose entry has litellm_key_ref calls
// LiteLLM with its own key, and an app without one uses the deployment key.
func TestModelCallUsesAppKey(t *testing.T) {
	h := newKeysHarness(t, "")
	h.bao.set("model-keys/app-a", "app-a-key-fake", 1)
	h.bao.set(tagSecretPath, "tag-secret-fake", 1)

	if out := h.run(t, "run-key-a", "t1", appNameOf(t, "app-a"), "model-keys/app-a"); out.StopReason != "final" {
		t.Fatalf("app-a StopReason = %q, want final", out.StopReason)
	}
	if out := h.run(t, "run-key-b", "t1", appNameOf(t, "app-b"), ""); out.StopReason != "final" {
		t.Fatalf("app-b StopReason = %q, want final", out.StopReason)
	}
	reqs := h.llm.requests()
	if len(reqs) != 2 {
		t.Fatalf("LiteLLM requests = %d, want 2", len(reqs))
	}
	if reqs[0].auth != "Bearer app-a-key-fake" {
		t.Errorf("app with litellm_key_ref used %q, want its own key", reqs[0].auth)
	}
	if reqs[1].auth != "Bearer "+deploymentKey {
		t.Errorf("app without litellm_key_ref used %q, want the deployment key", reqs[1].auth)
	}
}

// TestModelKeyFailsClosed proves MET-3: an app with litellm_key_ref whose key
// cannot be read, never or for more than 15 minutes, has its model call
// refused with model_key_unavailable, and LiteLLM receives no request, with
// the deployment key or otherwise.
func TestModelKeyFailsClosed(t *testing.T) {
	t.Run("OpenBao unreachable at first use", func(t *testing.T) {
		closed := httptest.NewServer(http.NotFoundHandler())
		closedURL := closed.URL
		closed.Close()
		h := newKeysHarness(t, closedURL)
		out := h.run(t, "run-unreachable", "t1", appNameOf(t, "app-a"), "model-keys/app-a")
		if out.StopReason != "model_key_unavailable" {
			t.Errorf("StopReason = %q, want model_key_unavailable", out.StopReason)
		}
		if reqs := h.llm.requests(); len(reqs) != 0 {
			t.Errorf("LiteLLM received %d requests (first auth %q), want none", len(reqs), reqs[0].auth)
		}
	})

	t.Run("cached key older than 15 minutes", func(t *testing.T) {
		collect, restore := telemetry.InstallTestMetricReader()
		t.Cleanup(restore)
		h := newKeysHarness(t, "")
		h.bao.set("model-keys/app-a", "app-a-key-fake", 1)
		h.bao.set(tagSecretPath, "tag-secret-fake", 1)
		if out := h.run(t, "run-fresh", "t1", appNameOf(t, "app-a"), "model-keys/app-a"); out.StopReason != "final" {
			t.Fatalf("fresh key StopReason = %q, want final", out.StopReason)
		}
		// Only the model key goes away; the tag secret stays readable, so the
		// refusal is the key's.
		h.bao.mu.Lock()
		delete(h.bao.secrets, "model-keys/app-a")
		h.bao.mu.Unlock()
		h.clk.advance(16 * time.Minute)
		out := h.run(t, "run-stale", "t1", appNameOf(t, "app-a"), "model-keys/app-a")
		if out.StopReason != "model_key_unavailable" {
			t.Errorf("stale key StopReason = %q, want model_key_unavailable", out.StopReason)
		}
		reqs := h.llm.requests()
		if len(reqs) != 1 {
			t.Errorf("LiteLLM requests = %d, want only the fresh run's 1", len(reqs))
		}
		for _, r := range reqs {
			if r.auth == "Bearer "+deploymentKey {
				t.Errorf("LiteLLM received a request with the deployment key")
			}
		}
		var keyUnavailable int64
		for _, p := range collect() {
			if p.Name == "agentruntime.model.errors" && p.Labels["kind"] == "key_unavailable" && p.Labels["app"] == "app-a" {
				keyUnavailable += p.Value
			}
		}
		if keyUnavailable != 1 {
			t.Errorf("model.errors{kind=key_unavailable,app=app-a} = %d, want 1", keyUnavailable)
		}
	})
}

// TestTenancyTagSecretFailsClosed proves MET-6: with the tenancy-tag secret
// never readable, or last read 16 minutes ago, the model call is refused with
// model_key_unavailable and LiteLLM receives no request, neither without
// metadata nor with a fallback tag. The app has no litellm_key_ref, so the
// deployment key would otherwise be used.
func TestTenancyTagSecretFailsClosed(t *testing.T) {
	h := newKeysHarness(t, "")
	app := appNameOf(t, "app-b")

	if out := h.run(t, "run-tag-never", "t1", app, ""); out.StopReason != "model_key_unavailable" {
		t.Errorf("never readable: StopReason = %q, want model_key_unavailable", out.StopReason)
	}
	if n := len(h.llm.requests()); n != 0 {
		t.Fatalf("never readable: LiteLLM received %d requests, want none", n)
	}

	h.bao.set(tagSecretPath, "tag-secret-fake", 1)
	if out := h.run(t, "run-tag-ok", "t1", app, ""); out.StopReason != "final" {
		t.Fatalf("readable: StopReason = %q, want final", out.StopReason)
	}
	h.bao.setFail(true, "unavailable")
	h.clk.advance(16 * time.Minute)
	if out := h.run(t, "run-tag-stale", "t1", app, ""); out.StopReason != "model_key_unavailable" {
		t.Errorf("stale: StopReason = %q, want model_key_unavailable", out.StopReason)
	}
	reqs := h.llm.requests()
	if len(reqs) != 1 {
		t.Fatalf("LiteLLM requests = %d, want only the readable run's 1", len(reqs))
	}
	if md := metadataOf(t, reqs[0]); !tagPattern.MatchString(md["tenancy"]) {
		t.Errorf("the one sent call's tenancy = %q, want a tag", md["tenancy"])
	}
}

// TestLiteLLMMetadata proves MET-4: every request body carries metadata with
// exactly app and tenancy; tenancy is the keyed tag for the run's app and
// tenancy key, differs between two apps for the same tenant, and never equals
// or contains the tn_ tenancy key.
func TestLiteLLMMetadata(t *testing.T) {
	h := newKeysHarness(t, "")
	const secret = "tag-secret-fake"
	h.bao.set(tagSecretPath, secret, 1)

	// Both runs use the same issuer and raw tenant, so their tenancy keys are
	// equal and only the app name separates the tags.
	tk := tenancy.KeyFor(appTestIssuer, "t1")
	for _, name := range []string{"app-a", "app-b"} {
		if out := h.run(t, "run-md-"+name, "t1", appNameOf(t, name), ""); out.StopReason != "final" {
			t.Fatalf("%s StopReason = %q, want final", name, out.StopReason)
		}
	}
	reqs := h.llm.requests()
	if len(reqs) != 2 {
		t.Fatalf("LiteLLM requests = %d, want 2", len(reqs))
	}
	tags := map[string]string{}
	for i, name := range []string{"app-a", "app-b"} {
		md := metadataOf(t, reqs[i])
		keys := make([]string, 0, len(md))
		for k := range md {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if strings.Join(keys, ",") != "app,tenancy" {
			t.Errorf("%s metadata members = %v, want exactly app and tenancy", name, keys)
		}
		if md["app"] != name {
			t.Errorf("%s metadata app = %q, want the registry name", name, md["app"])
		}
		tag := md["tenancy"]
		if !tagPattern.MatchString(tag) {
			t.Errorf("%s tenancy = %q, does not match %s", name, tag, tagPattern)
		}
		if want := expectedTag(secret, 1, name, tk); tag != want {
			t.Errorf("%s tenancy = %q, want TenancyTag %q", name, tag, want)
		}
		if tag == tk.String() || strings.Contains(tag, tk.String()) || strings.Contains(tag, "tn_") {
			t.Errorf("%s tenancy carries the tn_ tenancy key", name)
		}
		for _, r := range reqs {
			if strings.Contains(string(r.body["metadata"]), "t1") {
				t.Errorf("metadata carries the raw tenant: %s", r.body["metadata"])
			}
		}
		tags[name] = tag
	}
	if tags["app-a"] == tags["app-b"] {
		t.Errorf("two apps share the tenancy tag %q for the same tenant", tags["app-a"])
	}
}

// TestModelKeyCanary proves a model key's value appears in no log line, span,
// event, audit record, metric label or error string: neither on a successful
// call nor when the key later becomes unreadable (the resolver's error and
// OpenBao's failure body stay out too).
func TestModelKeyCanary(t *testing.T) {
	const canary = "CANARY-MODEL-KEY-91f3"
	const bodyCanary = "CANARY-BAO-BODY-91f3"

	exp := tracetest.NewInMemoryExporter()
	restoreSpans := telemetry.InstallTestExporter(exp)
	t.Cleanup(restoreSpans)
	collect, restoreMetrics := telemetry.InstallTestMetricReader()
	t.Cleanup(restoreMetrics)
	sink := &lockedBuffer{}
	prev := slog.Default()
	// The Restate endpoint captures the default handler, so it is installed
	// before the harness starts.
	slog.SetDefault(slog.New(telemetry.NewLogHandler(slog.NewJSONHandler(sink, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	t.Cleanup(func() { slog.SetDefault(prev) })

	h := newKeysHarness(t, "")
	h.bao.set("model-keys/app-a", canary, 1)
	h.bao.set(tagSecretPath, "tag-secret-fake", 1)
	app := appNameOf(t, "app-a")

	outs := []agent.RunOutput{h.run(t, "run-canary-ok", "t1", app, "model-keys/app-a")}
	if outs[0].StopReason != "final" {
		t.Fatalf("StopReason = %q, want final", outs[0].StopReason)
	}
	if reqs := h.llm.requests(); len(reqs) != 1 || reqs[0].auth != "Bearer "+canary {
		t.Fatalf("the canary key did not reach LiteLLM: the test would prove nothing")
	}
	h.bao.setFail(true, bodyCanary)
	h.clk.advance(16 * time.Minute)
	t.Cleanup(func() {
		if t.Failed() {
			sink.mu.Lock()
			t.Logf("captured logs:\n%s", sink.buf.String())
			sink.mu.Unlock()
		}
	})
	outs = append(outs, h.run(t, "run-canary-stale", "t1", app, "model-keys/app-a"))
	if outs[1].StopReason != "model_key_unavailable" {
		t.Fatalf("StopReason = %q, want model_key_unavailable", outs[1].StopReason)
	}

	check := func(where, got string) {
		t.Helper()
		for _, c := range []string{canary, bodyCanary} {
			if strings.Contains(got, c) {
				t.Errorf("%s carries %s: %q", where, c, got)
			}
		}
	}
	sawUnavailableLog := false
	for _, line := range sink.lines(t) {
		raw, _ := json.Marshal(line)
		check("log line", string(raw))
		if line["msg"] == "model key unavailable" {
			sawUnavailableLog = true
		}
	}
	if !sawUnavailableLog {
		t.Error("no \"model key unavailable\" log line: the log check would prove nothing")
	}
	for _, s := range exp.GetSpans() {
		check("span name", s.Name)
		check("span status", s.Status.Description)
		for _, kv := range s.Attributes {
			check("span attribute "+string(kv.Key), kv.Value.String())
		}
		for _, ev := range s.Events {
			check("span event", ev.Name)
			for _, kv := range ev.Attributes {
				check("span event attribute "+string(kv.Key), kv.Value.String())
			}
		}
	}
	for _, p := range collect() {
		for k, v := range p.Labels {
			check("metric label "+k, v)
		}
	}
	for _, out := range outs {
		raw, _ := json.Marshal(out)
		check("run output", string(raw))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, name := range []string{natsx.StreamRunEvents, natsx.StreamAuditEvents} {
		stream, err := h.js.Stream(ctx, name)
		if err != nil {
			t.Fatalf("Stream %s: %v", name, err)
		}
		info, err := stream.Info(ctx)
		if err != nil {
			t.Fatalf("stream %s info: %v", name, err)
		}
		if info.State.Msgs == 0 {
			t.Errorf("stream %s is empty: the check would prove nothing", name)
		}
		for seq := uint64(1); seq <= info.State.LastSeq; seq++ {
			msg, err := stream.GetMsg(ctx, seq)
			if err != nil {
				continue
			}
			check(name+" message", string(msg.Data))
		}
	}
}

// legacySend sends one legacy run-token message through the Thread object, as
// apigw's legacy SendMessage does, and waits for the run's output.
func (h *keysHarness) legacySend(t *testing.T, thread string, app telemetry.AppName) (string, agent.RunOutput) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var send agent.SendOutput
	if err := h.ing.Call(ctx, "Thread", testThreadKey("t1", thread), "Send",
		withTenantKey(testThreadKey("t1", thread), agent.SendInput{Tenant: "t1", TenantKey: testTenantKey("t1"), Messages: userMessages("hello"), AppName: app}), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, h.ing, send.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput(%s): %v", send.RunID, err)
	}
	return send.RunID, out
}

// TestLegacySendWithModelKeys proves the legacy run-token path still runs with
// ModelKeys configured: the run completes with the deployment key, its
// LiteLLM metadata carries app legacy and the keyed tag computed for app
// legacy, and every metric it records carries app="legacy", never app="".
// TODO(R3 Task 12): remove with the legacy path.
func TestLegacySendWithModelKeys(t *testing.T) {
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	h := newKeysHarnessWith(t, "", &agent.ThreadObject{})
	const secret = "tag-secret-fake"
	h.bao.set(tagSecretPath, secret, 1)

	// As apigw's legacy SendMessage sends it, and with no label at all (a
	// legacy run input from before the label existed).
	for i, app := range []telemetry.AppName{telemetry.LegacyAppName(), {}} {
		if _, out := h.legacySend(t, fmt.Sprintf("legacy%d", i), app); out.StopReason != "final" {
			t.Fatalf("legacy run %d StopReason = %q, want final", i, out.StopReason)
		}
	}
	reqs := h.llm.requests()
	if len(reqs) != 2 {
		t.Fatalf("LiteLLM requests = %d, want 2", len(reqs))
	}
	want := expectedTag(secret, 1, "legacy", testTenantKey("t1"))
	for i, r := range reqs {
		if r.auth != "Bearer "+deploymentKey {
			t.Errorf("legacy run %d used %q, want the deployment key", i, r.auth)
		}
		md := metadataOf(t, r)
		if md["app"] != "legacy" || md["tenancy"] != want {
			t.Errorf("legacy run %d metadata = %v, want app legacy and tenancy %s", i, md, want)
		}
	}
	runs := int64(0)
	for _, p := range collect() {
		v, ok := p.Labels["app"]
		if ok && v == "" {
			t.Errorf("metric %s recorded app=\"\"", p.Name)
		}
		if ok && v != "legacy" {
			t.Errorf("metric %s app = %q, want legacy", p.Name, v)
		}
		if p.Name == "agentruntime.runs" && v == "legacy" {
			runs += p.Value
		}
	}
	if runs != 2 {
		t.Errorf("agentruntime.runs{app=legacy} = %d, want 2", runs)
	}
}

// TestModelAuthErrorBodyNotKept proves LiteLLM's answer to a refused per-app
// key never travels on: the 401 body carries a key-like canary, and the canary
// appears in no run output, log line, Restate journal entry or run event.
func TestModelAuthErrorBodyNotKept(t *testing.T) {
	const canary = "sk-CANARY-TAIL-4c1d"
	sink := &lockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(telemetry.NewLogHandler(slog.NewJSONHandler(sink, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	t.Cleanup(func() { slog.SetDefault(prev) })

	h := newKeysHarness(t, "")
	h.bao.set("model-keys/app-a", "app-a-key-fake", 1)
	h.bao.set(tagSecretPath, "tag-secret-fake", 1)
	h.llm.mu.Lock()
	h.llm.failStatus = http.StatusUnauthorized
	h.llm.failBody = `{"error":{"message":"Authentication Error, Invalid proxy server token passed. Received API Key = ` + canary + `, Key Hash (Token) = CANARYHASH4c1d"}}`
	h.llm.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	settings := appLimitSettings("t1", "th-auth")
	in := appRunInput(settings, "run-auth-401", time.Now().Unix())
	in.AppName = appNameOf(t, "app-a")
	in.LiteLLMKeyRef = "model-keys/app-a"
	var put agent.PutResult
	if err := h.ing.Call(ctx, "Thread", agent.ThreadKey(in.TenantKey, in.ThreadID), "PutSettings", settings, &put); err != nil {
		t.Fatalf("seed thread settings: %v", err)
	}
	if err := testenv.RelaySend(ctx, h.ing, testenv.RelayWorkflow, "Run", in.RunID, "Run", in); err != nil {
		t.Fatalf("start run: %v", err)
	}
	var out agent.RunOutput
	outErr := waitWorkflowOutput(ctx, t, h.ing, in.RunID, &out)
	if outErr == nil {
		t.Fatalf("a run refused by LiteLLM with 401 finished: %+v", out)
	}
	if len(h.llm.requests()) == 0 {
		t.Fatal("LiteLLM saw no request: the test would prove nothing")
	}

	check := func(where, got string) {
		t.Helper()
		for _, c := range []string{"CANARY", "Received API Key", "Key Hash"} {
			if strings.Contains(got, c) {
				t.Errorf("%s carries LiteLLM's response body (%q)", where, c)
			}
		}
	}
	check("run output error", outErr.Error())
	for _, line := range sink.lines(t) {
		raw, _ := json.Marshal(line)
		check("log line", string(raw))
	}
	journal := testenv.RestateQuery(t, *h.ing, "select entry_json from sys_journal")
	if len(journal) == 0 {
		t.Fatal("Restate holds no journal entries: the check would prove nothing")
	}
	for _, row := range journal {
		raw, _ := row["entry_json"].(string)
		check("journal entry", journalBytesText(t, raw))
	}
	stream, err := h.js.Stream(ctx, natsx.StreamRunEvents)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		t.Fatalf("stream info: %v", err)
	}
	if info.State.Msgs == 0 {
		t.Fatal("no run events: the check would prove nothing")
	}
	for seq := uint64(1); seq <= info.State.LastSeq; seq++ {
		if msg, err := stream.GetMsg(ctx, seq); err == nil {
			check("run event", string(msg.Data))
		}
	}
}

// journalBytesText decodes a sys_journal entry_json, whose payloads are JSON
// arrays of bytes, into readable text so a canary inside a payload is visible.
func journalBytesText(t *testing.T, raw string) string {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return raw
	}
	var b strings.Builder
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			b.WriteString(x)
			b.WriteByte(' ')
		case map[string]any:
			for k, e := range x {
				b.WriteString(k)
				b.WriteByte(' ')
				walk(e)
			}
		case []any:
			bytesOK := len(x) > 0
			buf := make([]byte, 0, len(x))
			for _, e := range x {
				n, ok := e.(float64)
				if !ok || n < 0 || n > 255 || n != float64(int(n)) {
					bytesOK = false
					break
				}
				buf = append(buf, byte(n))
			}
			if bytesOK {
				b.Write(buf)
				b.WriteByte(' ')
				return
			}
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(v)
	return b.String()
}

// TestAppRunWithoutAppNameRefused proves an app run input without the
// registry name is refused before any model call: it can never run unlabelled
// or fall into the legacy label.
func TestAppRunWithoutAppNameRefused(t *testing.T) {
	h := newKeysHarness(t, "")
	h.bao.set(tagSecretPath, "tag-secret-fake", 1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	settings := appLimitSettings("t1", "th-noname")
	in := appRunInput(settings, "run-noname", time.Now().Unix())
	in.AppName = telemetry.AppName{}
	var put agent.PutResult
	if err := h.ing.Call(ctx, "Thread", agent.ThreadKey(in.TenantKey, in.ThreadID), "PutSettings", settings, &put); err != nil {
		t.Fatalf("seed thread settings: %v", err)
	}
	if err := testenv.RelaySend(ctx, h.ing, testenv.RelayWorkflow, "Run", in.RunID, "Run", in); err != nil {
		t.Fatalf("start run: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, h.ing, in.RunID, &out); err == nil {
		t.Fatalf("an app run without an app name finished: %+v", out)
	}
	if n := len(h.llm.requests()); n != 0 {
		t.Errorf("LiteLLM received %d requests, want none", n)
	}
}
