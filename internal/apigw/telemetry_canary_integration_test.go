package apigw_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/inputfetch"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// canaryStrings returns every marker the canary run plants. None of them may
// leave the process through a span, metric or log record.
func canaryStrings() []string {
	return []string{
		"CANARYTHREAD",
		"CANARYTENANT",
		"CANARYPERSON",
		"CANARYCTX",
		"CANARY-PROMPT",
		"CANARY-FILE.pdf",
		"CANARY-SIG",
		"CANARY-OUT",
	}
}

// checkForbiddenStrings fails for every forbidden string found in text.
func checkForbiddenStrings(t *testing.T, where, text string, forbidden []string) {
	t.Helper()
	for _, marker := range forbidden {
		if strings.Contains(text, marker) {
			t.Errorf("%s contains forbidden string %q: %q", where, marker, text)
		}
	}
}

// checkForbiddenKeys walks every JSON key in doc and fails on a MustNeverAppear
// key.
func checkForbiddenKeys(t *testing.T, where string, doc any) {
	t.Helper()
	switch x := doc.(type) {
	case map[string]any:
		for key, value := range x {
			if slices.Contains(telemetry.MustNeverAppear, key) {
				t.Errorf("%s contains forbidden key %q", where, key)
			}
			checkForbiddenKeys(t, where, value)
		}
	case []any:
		for _, item := range x {
			checkForbiddenKeys(t, where, item)
		}
	}
}

// TestTelemetryCanaries runs one App thread end to end with every content,
// credential and identity marker set, then proves none of them, and no
// MustNeverAppear key, reaches an exported span, metric or log record. The
// run's derived at_ thread key, run id and message-token jti are present.
func TestTelemetryCanaries(t *testing.T) {
	if testing.Short() {
		t.Skip("the end-to-end canary needs Docker for Restate")
	}

	const (
		canaryThread   = "thr_CANARYTHREAD_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
		canaryTenant   = "CANARYTENANT"
		canaryPerson   = "CANARYPERSON"
		canaryCtxValue = "CANARYCTX"
		canaryPrompt   = "CANARY-PROMPT"
		canaryFileName = "CANARY-FILE.pdf"
		canarySig      = "CANARY-SIG"
		canaryOut      = "CANARY-OUT"
	)

	exp := tracetest.NewInMemoryExporter()
	t.Cleanup(telemetry.InstallTestExporter(exp))
	collectMetrics, restoreMetrics := telemetry.InstallTestMetricReader()
	t.Cleanup(restoreMetrics)

	var logs logBuffer
	previousLogger := slog.Default()
	// The production stdout sink wraps its handler with NewLogHandler; capture
	// exactly what that sink would write.
	slog.SetDefault(slog.New(telemetry.NewLogHandler(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })

	inputBody := "canary input\n"
	inputSum := sha256.Sum256([]byte(inputBody))
	inputSHA := hex.EncodeToString(inputSum[:])
	inputSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(inputBody))
	}))
	t.Cleanup(inputSrv.Close)
	inputURL, err := url.Parse(inputSrv.URL)
	if err != nil {
		t.Fatalf("parse input server URL: %v", err)
	}
	inputs := inputfetch.New(inputfetch.Config{
		AllowedHosts: []string{inputURL.Hostname()},
		AllowPrivate: true,
		Timeout:      30 * time.Second,
	})

	w := startE2EWorld(t)
	gw := startE2EGateway(t, apigw.Config{
		App:          w.registry,
		DeploymentID: e2eDeployment,
		AppSigner:    w.signer,
		Replay:       w.replay,
		Keys:         w.keys,
		Inputs:       inputs,
	}, w.js, &w.ing)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	settings := e2eSettings(1, labels.Label{Level: "internal"}, 5)
	settings.Thread = canaryThread
	settings.Tenant = canaryTenant
	settings.Ctx = map[string]string{"flowdoc": canaryCtxValue}
	rawSettings := w.app.SignSettings(settings)
	w.app.SetSettings(canaryThread, rawSettings)
	if _, err := gw.app.CreateThread(ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{Settings: rawSettings})); err != nil {
		t.Fatalf("CreateThread: %v", err)
	}

	devFile, devEntry := devInput(t, canaryFileName, "canary file body", "internal", nil)
	const inputName = "canary-input.txt"
	inputLabel, err := labels.Parse("internal", nil)
	if err != nil {
		t.Fatalf("parse input label: %v", err)
	}
	inputEntry := appauth.InputEntry{Set: "input", Name: inputName, SHA256: inputSHA, Label: inputLabel}
	digest := inputsDigest(t, devEntry, inputEntry)
	now := time.Now()
	jti := fmt.Sprintf("jti_canary_%d", now.UnixNano())
	token := w.app.SignMessage(appauth.MessageToken{
		Iss:             e2eIss,
		Sub:             canaryPerson,
		Tenant:          canaryTenant,
		Thread:          canaryThread,
		SettingsVersion: 1,
		Inputs:          digest,
		Messages:        messagesDigestOf(t, []*v1.Message{{Id: "m1", Role: "user", Content: canaryPrompt}}),
		JTI:             jti,
		IAT:             now.Unix(),
		EXP:             now.Unix() + 900,
		Ctx:             map[string]string{"flowdoc": canaryCtxValue},
	})
	w.llm.script(func(int) []string { return e2eText(canaryOut) })
	sent, err := gw.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
		ThreadId: canaryThread,
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: canaryPrompt}},
		DevFiles: []*v1.DevFile{devFile},
		InputFiles: []*v1.InputFile{{
			Name:   inputName,
			Url:    inputSrv.URL + "/canary-input.txt?x=1&sig=" + canarySig,
			Sha256: inputSHA,
			Level:  "internal",
		}},
	}))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	out := w.runOutput(ctx, t, sent.Msg.GetRunId())
	if out.Final != canaryOut {
		t.Fatalf("run final = %q, want %q", out.Final, canaryOut)
	}

	ktID := appauth.InternalThreadID(e2eIss, canaryThread)
	assertNoCanaryLeaks(t, exp, collectMetrics(), logs.String(), sent.Msg.GetRunId(), jti, ktID)
}

// spanAttr returns the string value of key on s, if present.
func spanAttr(s tracetest.SpanStub, key string) (string, bool) {
	for _, kv := range s.Attributes {
		if string(kv.Key) == key {
			return kv.Value.String(), true
		}
	}
	return "", false
}

// assertNoTelemetryLeaks checks every telemetry sink collected during a test:
// no span name, attribute, event, status, metric name or label, or log line may
// carry any forbidden string, and no sink may carry a MustNeverAppear key.
func assertNoTelemetryLeaks(t *testing.T, exp *tracetest.InMemoryExporter, points []telemetry.TestMetricPoint, logText string, forbidden ...string) {
	t.Helper()

	spans := exp.GetSpans()
	for _, s := range spans {
		checkForbiddenStrings(t, "span name", s.Name, forbidden)
		for _, kv := range s.Attributes {
			key, value := string(kv.Key), kv.Value.String()
			checkForbiddenStrings(t, "span attribute key", key, forbidden)
			checkForbiddenStrings(t, "span attribute "+key, value, forbidden)
			if slices.Contains(telemetry.MustNeverAppear, key) {
				t.Errorf("span %q carries forbidden key %q", s.Name, key)
			}
		}
		for _, ev := range s.Events {
			checkForbiddenStrings(t, "span event name", ev.Name, forbidden)
			for _, kv := range ev.Attributes {
				key, value := string(kv.Key), kv.Value.String()
				checkForbiddenStrings(t, "span event attribute key", key, forbidden)
				checkForbiddenStrings(t, "span event attribute value", value, forbidden)
				if slices.Contains(telemetry.MustNeverAppear, key) {
					t.Errorf("span %q event %q carries forbidden key %q", s.Name, ev.Name, key)
				}
			}
		}
		checkForbiddenStrings(t, "span status", s.Status.Description, forbidden)
	}

	for _, p := range points {
		checkForbiddenStrings(t, "metric name", p.Name, forbidden)
		for key, value := range p.Labels {
			checkForbiddenStrings(t, "metric label key", key, forbidden)
			checkForbiddenStrings(t, "metric label value", value, forbidden)
			if slices.Contains(telemetry.MustNeverAppear, key) {
				t.Errorf("metric %q carries forbidden label %q", p.Name, key)
			}
		}
	}

	checkForbiddenStrings(t, "log capture", logText, forbidden)
	for _, line := range strings.Split(strings.TrimSuffix(logText, "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var doc any
		if err := json.Unmarshal([]byte(line), &doc); err != nil {
			t.Fatalf("decode captured log line: %v", err)
		}
		checkForbiddenKeys(t, "captured log", doc)
	}
}

// assertNoCanaryLeaks checks every telemetry sink collected during the canary
// run: spans must carry the MustAppear keys (with rpc.method on the gateway's
// RPC span, as the verifier expects), the run span must carry the run id,
// message-token jti and derived at_ thread id, and no sink may contain a canary
// string or a MustNeverAppear key.
func assertNoCanaryLeaks(t *testing.T, exp *tracetest.InMemoryExporter, points []telemetry.TestMetricPoint, logText, runID, jti, ktID string) {
	t.Helper()

	assertNoTelemetryLeaks(t, exp, points, logText, canaryStrings()...)

	spans := exp.GetSpans()
	seenAttrs := make(map[string]bool)
	var runSpan tracetest.SpanStub
	foundRun := false
	for _, s := range spans {
		for _, kv := range s.Attributes {
			seenAttrs[string(kv.Key)] = true
		}
		if s.Name == "run" {
			if id, ok := spanAttr(s, telemetry.AttrRunID); ok && id == runID {
				runSpan, foundRun = s, true
			}
		}
	}
	if !foundRun {
		t.Fatalf("no exported run span for run %q", runID)
	}

	for _, key := range telemetry.MustAppear {
		if key == "rpc.method" {
			// rpc.method sits on the gateway's RPC span, not the run span.
			if !seenAttrs[key] {
				t.Errorf("no exported span carries MustAppear key %q", key)
			}
			continue
		}
		if _, ok := spanAttr(runSpan, key); !ok {
			t.Errorf("run span is missing MustAppear key %q", key)
		}
	}
	if got, _ := spanAttr(runSpan, telemetry.AttrRunID); got != runID {
		t.Errorf("run span %s = %q, want %q", telemetry.AttrRunID, got, runID)
	}
	if got, _ := spanAttr(runSpan, telemetry.AttrCorrelationID); got != jti {
		t.Errorf("run span %s = %q, want the token jti %q", telemetry.AttrCorrelationID, got, jti)
	}
	if got, _ := spanAttr(runSpan, telemetry.AttrThread); got != ktID {
		t.Errorf("run span %s = %q, want the derived at_ thread id %q", telemetry.AttrThread, got, ktID)
	}
	sawKT := false
	for _, s := range spans {
		for _, kv := range s.Attributes {
			if strings.HasPrefix(kv.Value.String(), "at_") {
				sawKT = true
			}
		}
	}
	if !sawKT {
		t.Error("no exported span carries a at_ thread id")
	}
}
