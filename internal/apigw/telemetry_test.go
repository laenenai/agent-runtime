package apigw_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/toolauth"
)

// installInboundTelemetry points the global tracer and meter at in-memory
// collectors for one test and restores them afterwards. It mirrors what a
// binary's telemetry.Setup does, without an endpoint.
func installInboundTelemetry(t *testing.T) (*tracetest.InMemoryExporter, func(string) int64) {
	t.Helper()
	exp := tracetest.NewInMemoryExporter()
	restoreTrace := telemetry.InstallTestExporter(exp)
	redacted, restoreMeter := telemetry.InstallTestMeter()
	t.Cleanup(func() {
		restoreMeter()
		restoreTrace()
	})
	return exp, redacted
}

// captureTestLogs sends the default logger to a buffer and restores it.
func captureTestLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

// serverSpanSince returns the first server span exported at or after from.
func serverSpanSince(t *testing.T, spans tracetest.SpanStubs, from int) tracetest.SpanStub {
	t.Helper()
	for i := from; i < len(spans); i++ {
		if spans[i].SpanKind == trace.SpanKindServer {
			return spans[i]
		}
	}
	t.Fatalf("no server span among %d exported spans", len(spans)-from)
	return tracetest.SpanStub{}
}

func TestInboundTraceparentIsLink(t *testing.T) {
	exp, _ := installInboundTelemetry(t)
	fs := &fakeSender{runID: "r1"}
	c := newClients(t, apigw.Config{DevAuth: true}, nil, fs)

	const (
		traceHex = "4bf92f3577b34da6a3ce929d0e0e4736"
		spanHex  = "00f067aa0ba902b7"
	)
	tid, err := trace.TraceIDFromHex(traceHex)
	if err != nil {
		t.Fatalf("parse trace id: %v", err)
	}
	sid, err := trace.SpanIDFromHex(spanHex)
	if err != nil {
		t.Fatalf("parse span id: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req := connect.NewRequest(&v1.SendMessageRequest{ThreadId: "s1", Messages: userMessages("hi")})
	req.Header().Set("traceparent", "00-"+traceHex+"-"+spanHex+"-01")
	withDev(t, req, "t1")
	if _, err := c.threads.SendMessage(ctx, req); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}

	span := serverSpanSince(t, exp.GetSpans(), 0)
	if span.SpanContext.TraceID() == tid {
		t.Errorf("server span trace id = %s, want a new root, not the caller's", tid)
	}
	var linked bool
	for _, link := range span.Links {
		if link.SpanContext.TraceID() == tid && link.SpanContext.SpanID() == sid {
			linked = true
		}
	}
	if !linked {
		t.Errorf("server span links = %v, want a link to (%s, %s)", span.Links, tid, sid)
	}
}

func TestInboundTraceContextBounded(t *testing.T) {
	exp, redacted := installInboundTelemetry(t)
	logs := captureTestLogs(t)
	fs := &fakeSender{runID: "r1"}
	c := newClients(t, apigw.Config{DevAuth: true}, nil, fs)

	const (
		goodTrace = "4bf92f3577b34da6a3ce929d0e0e4736"
		goodSpan  = "00f067aa0ba902b7"
	)
	manyMembers := make([]string, 33)
	for i := range manyMembers {
		manyMembers[i] = fmt.Sprintf("k%d=v", i)
	}

	cases := []struct {
		name        string
		traceparent string
		tracestate  string
	}{
		{name: "bad hex", traceparent: "00-" + strings.Repeat("z", 32) + "-" + goodSpan + "-01"},
		{name: "version ff", traceparent: "ff-" + goodTrace + "-" + goodSpan + "-01"},
		{name: "all-zero trace id", traceparent: "00-" + strings.Repeat("0", 32) + "-" + goodSpan + "-01"},
		{name: "fifty-six characters", traceparent: "00-" + goodTrace + "-" + goodSpan + "-010"},
		{name: "four kilobytes of junk", traceparent: strings.Repeat("x", 4096)},
		{name: "tracestate over 512 bytes", tracestate: "k=" + strings.Repeat("v", 511)},
		{name: "tracestate over 32 members", tracestate: strings.Join(manyMembers, ",")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			beforeSpans := len(exp.GetSpans())
			beforeDrops := redacted("context")

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			req := connect.NewRequest(&v1.SendMessageRequest{ThreadId: "s1", Messages: userMessages("hi")})
			if tc.traceparent != "" {
				req.Header().Set("traceparent", tc.traceparent)
			}
			if tc.tracestate != "" {
				req.Header().Set("tracestate", tc.tracestate)
			}
			withDev(t, req, "t1")
			if _, err := c.threads.SendMessage(ctx, req); err != nil {
				t.Fatalf("SendMessage: %v", err)
			}

			span := serverSpanSince(t, exp.GetSpans(), beforeSpans)
			if links := span.Links; len(links) != 0 {
				t.Errorf("server span links = %v, want none", links)
			}
			if got := redacted("context") - beforeDrops; got != 1 {
				t.Errorf("redacted{signal=context} increased by %d, want 1", got)
			}
			for _, raw := range []string{tc.traceparent, tc.tracestate} {
				if raw != "" && strings.Contains(logs.String(), raw) {
					t.Errorf("a log record contains the dropped trace-context value")
				}
			}
		})
	}

	t.Run("app authenticated call links traceparent and sends no tracestate", func(t *testing.T) {
		const (
			thread = "thr-app-telemetry"
			tenant = "t1"
		)
		stored := storedSettings(tenant, thread, 1, labels.Label{Level: "public"})

		var sentTraceparent, sentTracestate string
		var app *appfake.App
		ingress := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.HasSuffix(r.URL.Path, "/Send") {
				sentTraceparent = r.Header.Get("traceparent")
				sentTracestate = r.Header.Get("tracestate")
				_ = json.NewEncoder(w).Encode(agent.SendOutput{RunID: "r1"})
				return
			}
			if strings.HasSuffix(r.URL.Path, "/Capabilities") {
				_ = json.NewEncoder(w).Encode(map[string]map[string]string{
					"context": {"endpoint": app.Endpoint(), "audience": "kin-skills"},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(stored)
		}))
		t.Cleanup(ingress.Close)

		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate runtime key: %v", err)
		}
		signer := toolauth.NewSigner(priv, "runtime-test")
		jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(signer.JWKS())
		}))
		t.Cleanup(jwks.Close)

		app = appfake.Start(t, appfake.Options{
			Iss:            appSendIssuer,
			DeploymentID:   appSendDeployment,
			RuntimeJWKSURL: jwks.URL,
		})
		app.SetSettings(thread, app.SignSettings(stored))

		issuerFile := filepath.Join(t.TempDir(), "issuers.yaml")
		doc := fmt.Sprintf("deployment_id: %s\nissuers:\n  - iss: %s\n    name: app\n    jwks_url: %s\n    dev: true\n    capabilities:\n      context:\n        endpoint: %s\n        audience: kin-skills\n",
			appSendDeployment, appSendIssuer, app.JWKSURL(), app.Endpoint())
		if err := os.WriteFile(issuerFile, []byte(doc), 0o600); err != nil {
			t.Fatalf("write issuer file: %v", err)
		}
		registry, err := appauth.LoadIssuers(issuerFile, false)
		if err != nil {
			t.Fatalf("load issuers: %v", err)
		}
		gw := httptest.NewServer(apigw.New(apigw.Config{
			App:          registry,
			DeploymentID: appSendDeployment,
			AppSigner:    signer,
			Replay:       authn.NewMemoryReplayCache(),
		}, nil, &restatex.Ingress{BaseURL: ingress.URL}))
		t.Cleanup(gw.Close)
		client := agentruntimev1connect.NewThreadServiceClient(gw.Client(), gw.URL)

		const (
			traceHex = "4bf92f3577b34da6a3ce929d0e0e4737"
			spanHex  = "00f067aa0ba902b8"
		)
		tid, err := trace.TraceIDFromHex(traceHex)
		if err != nil {
			t.Fatalf("parse trace id: %v", err)
		}
		sid, err := trace.SpanIDFromHex(spanHex)
		if err != nil {
			t.Fatalf("parse span id: %v", err)
		}

		now := time.Now()
		token := app.SignMessage(appauth.MessageToken{
			Iss:             appSendIssuer,
			Sub:             "u1",
			Tenant:          tenant,
			Thread:          thread,
			SettingsVersion: 1,
			Messages:        messagesDigestOf(t, userMessages("hi")),
			JTI:             fmt.Sprintf("j%d", now.UnixNano()),
			IAT:             now.Unix(),
			EXP:             now.Unix() + 900,
		})

		beforeSpans := len(exp.GetSpans())
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req := connect.NewRequest(&v1.SendMessageRequest{ThreadId: thread, Messages: userMessages("hi")})
		req.Header().Set("Authorization", "Bearer "+token)
		req.Header().Set("traceparent", "00-"+traceHex+"-"+spanHex+"-01")
		req.Header().Set("tracestate", "vendor=opaque")
		if _, err := client.SendMessage(ctx, req); err != nil {
			t.Fatalf("SendMessage: %v", err)
		}

		span := serverSpanSince(t, exp.GetSpans(), beforeSpans)
		var linked bool
		for _, link := range span.Links {
			if link.SpanContext.TraceID() == tid && link.SpanContext.SpanID() == sid {
				linked = true
			}
		}
		if !linked {
			t.Errorf("server span links = %v, want a link to (%s, %s)", span.Links, tid, sid)
		}
		if sentTracestate != "" {
			t.Errorf("outgoing ingress request tracestate = %q, want none", sentTracestate)
		}
		if want := span.SpanContext.TraceID().String(); !strings.Contains(sentTraceparent, want) {
			t.Errorf("outgoing ingress traceparent = %q, want the server span's trace id %s", sentTraceparent, want)
		}
	})
}
