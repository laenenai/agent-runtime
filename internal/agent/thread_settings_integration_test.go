package agent_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"
	restate "github.com/restatedev/sdk-go"
	"gopkg.in/yaml.v3"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	threadsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1/v1connect"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// testAppName is the registry name the gateway copies onto an app run (the
// test issuer entries are named app).
var testAppName = telemetry.AppNameFromRegistry("app")

const (
	appTestIssuer       = "https://app.example"
	appTestDeploymentID = "agent-runtime:test"
	appSettingsTyp      = "app-thread-settings+jwt"
)

// appTestSigner is a placeholder for the fake App of Task 11: one ES256 key,
// the kid its JWKS publishes, and a compact-JWS minter for settings documents.
type appTestSigner struct {
	key *ecdsa.PrivateKey
	kid string
}

func newAppTestSigner(t *testing.T) *appTestSigner {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ES256 key: %v", err)
	}
	thumb, err := (&jose.JSONWebKey{Key: &key.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	return &appTestSigner{key: key, kid: base64.RawURLEncoding.EncodeToString(thumb)}
}

// jwks returns the key set the test serves at the issuer's pinned URL.
func (s *appTestSigner) jwks(t *testing.T) []byte {
	t.Helper()
	data, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key:       &s.key.PublicKey,
		KeyID:     s.kid,
		Algorithm: string(jose.ES256),
		Use:       "sig",
	}}})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	return data
}

// sign returns payload as a compact JWS with typ and the signer's kid.
func (s *appTestSigner) sign(t *testing.T, typ string, payload any) string {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", s.kid)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: s.key}, opts)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	obj, err := signer.Sign(body)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	raw, err := obj.CompactSerialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	return raw
}

// appTestJWKS serves one key set and returns its URL.
func appTestJWKS(t *testing.T, signer *appTestSigner) string {
	t.Helper()
	data := signer.jwks(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

type appCapabilityEntry struct {
	Endpoint string `yaml:"endpoint"`
	Audience string `yaml:"audience"`
}

type appIssuerEntry struct {
	Iss              string                        `yaml:"iss"`
	Name             string                        `yaml:"name"`
	JWKSURL          string                        `yaml:"jwks_url"`
	ClientCertSHA256 string                        `yaml:"client_cert_sha256,omitempty"`
	Capabilities     map[string]appCapabilityEntry `yaml:"capabilities,omitempty"`
}

type appIssuersFile struct {
	DeploymentID string           `yaml:"deployment_id"`
	Issuers      []appIssuerEntry `yaml:"issuers"`
}

// newAppTestRegistry writes an issuer file and loads it as the gateway would.
func newAppTestRegistry(t *testing.T, jwksURL, deploymentID, clientCertPin string) *appauth.Registry {
	t.Helper()
	cfg := appIssuersFile{
		DeploymentID: deploymentID,
		Issuers: []appIssuerEntry{{
			Iss:              appTestIssuer,
			Name:             "app",
			JWKSURL:          jwksURL,
			ClientCertSHA256: clientCertPin,
			// Existing settings tests set approval_hold_seconds > 0, which
			// requires both signals and landing (design §12.1).
			Capabilities: map[string]appCapabilityEntry{
				string(appauth.CapSignals): {Endpoint: appTestIssuer + "/svc", Audience: "signals-aud"},
				string(appauth.CapLanding): {Endpoint: appTestIssuer + "/svc", Audience: "landing-aud"},
			},
		}},
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal issuers: %v", err)
	}
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write issuers: %v", err)
	}
	reg, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("LoadIssuers: %v", err)
	}
	return reg
}

// appTestSettings is a valid settings document with every required member.
func appTestSettings(tenant, thread, space, owner string, version uint64) appauth.Settings {
	return appauth.Settings{
		Iss:                 appTestIssuer,
		Aud:                 appTestDeploymentID,
		IAT:                 time.Now().Unix(),
		Thread:              thread,
		Tenant:              tenant,
		Space:               space,
		Owner:               owner,
		Version:             version,
		Ceiling:             labels.Label{Level: "internal"},
		Limits:              appauth.Limits{ModelCalls: 5, Seconds: 30, MaxApprovalsPerRun: 2, MaxRunSeconds: 600},
		ApprovalWaitSeconds: 10,
		ApprovalHoldSeconds: 60,
		ModelPolicy:         appauth.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_LOCAL"}},
	}
}

// appTestPayload renders Settings in the contract's wire names. appauth.Settings
// marshals labels.Label without its wire tags, so the signed payload is built
// explicitly rather than by marshalling the struct.
func appTestPayload(s appauth.Settings) map[string]any {
	payload := map[string]any{
		"iss":                   s.Iss,
		"aud":                   s.Aud,
		"iat":                   s.IAT,
		"thread":                s.Thread,
		"tenant":                s.Tenant,
		"space":                 s.Space,
		"owner":                 s.Owner,
		"settings_version":      s.Version,
		"ceiling":               map[string]any{"level": s.Ceiling.Level, "compartments": s.Ceiling.Compartments},
		"approval_wait_seconds": s.ApprovalWaitSeconds,
		"approval_hold_seconds": s.ApprovalHoldSeconds,
		"limits": map[string]any{
			"model_calls":           s.Limits.ModelCalls,
			"seconds":               s.Limits.Seconds,
			"max_approvals_per_run": s.Limits.MaxApprovalsPerRun,
			"max_run_seconds":       s.Limits.MaxRunSeconds,
		},
		"model_policy": map[string]any{
			"allowed_classes": s.ModelPolicy.AllowedClasses,
			"allowed_models":  s.ModelPolicy.AllowedModels,
		},
	}
	if len(s.Ctx) > 0 {
		payload["ctx"] = s.Ctx
	}
	return payload
}

// appThreadsEndpoint hosts the Thread object and the tenant index a App
// CreateThread needs.
func appThreadsEndpoint(t *testing.T) restatex.Ingress {
	t.Helper()
	return testenv.RestateEndpoint(t,
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&agent.ThreadGate{Callers: callerauthtest.Verifier()}),
		restate.Reflect(&agent.ThreadIndexObject{}),
	)
}

// appGateway mounts the gateway with reg and returns a client for the App
// thread service.
func appGateway(t *testing.T, reg *appauth.Registry, ing restatex.Ingress) threadsv1connect.ThreadServiceClient {
	t.Helper()
	srv := httptest.NewServer(apigw.New(apigw.Config{
		App:          reg,
		DeploymentID: appTestDeploymentID,
	}, nil, &ing))
	t.Cleanup(srv.Close)
	return threadsv1connect.NewThreadServiceClient(srv.Client(), srv.URL)
}

// appHarness is one test's signer, Restate endpoint and gateway.
type appHarness struct {
	signer *appTestSigner
	ing    *restatex.Ingress
	client threadsv1connect.ThreadServiceClient
}

// newAppHarness starts Restate and a gateway pinned to one freshly generated
// App key.
func newAppHarness(t *testing.T) *appHarness {
	t.Helper()
	signer := newAppTestSigner(t)
	reg := newAppTestRegistry(t, appTestJWKS(t, signer), appTestDeploymentID, "")
	ing := appThreadsEndpoint(t)
	return &appHarness{
		signer: signer,
		ing:    &ing,
		client: appGateway(t, reg, ing),
	}
}

// sign renders and signs one settings document.
func (h *appHarness) sign(t *testing.T, s appauth.Settings) string {
	t.Helper()
	return h.signer.sign(t, appSettingsTyp, appTestPayload(s))
}

// signWithoutSpace renders and signs one settings document with the optional
// space member absent.
func (h *appHarness) signWithoutSpace(t *testing.T, s appauth.Settings) string {
	t.Helper()
	payload := appTestPayload(s)
	delete(payload, "space")
	return h.signer.sign(t, appSettingsTyp, payload)
}

// appContext bounds one test's RPCs.
func appContext(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	return context.WithTimeout(context.Background(), 2*time.Minute)
}

// createThread calls CreateThread with raw and returns the response.
func createThread(ctx context.Context, c threadsv1connect.ThreadServiceClient, raw string) (*threadsv1.CreateThreadResponse, error) {
	res, err := c.CreateThread(ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{Settings: raw}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// updateThread calls UpdateThreadSettings with raw and returns the version.
func updateThread(ctx context.Context, c threadsv1connect.ThreadServiceClient, raw string) (uint64, error) {
	res, err := c.UpdateThreadSettings(ctx, connect.NewRequest(&threadsv1.UpdateThreadSettingsRequest{Settings: raw}))
	if err != nil {
		return 0, err
	}
	return res.Msg.GetSettingsVersion(), nil
}

// appInternalKey is the Restate key of a App thread: the tenant plus the
// derived internal id, never App's raw thread id.
func appInternalKey(tenant, thread string) string {
	return agent.ThreadKey(tenancy.KeyFor(appTestIssuer, tenant), appauth.InternalThreadID(appTestIssuer, thread))
}

// storedSettings reads the thread's newest verified settings through the
// object's shared handler. The key is the internal id, which is safe to print
// in a failure.
func storedSettings(ctx context.Context, t *testing.T, ing *restatex.Ingress, key string) appauth.Settings {
	t.Helper()
	var got appauth.Settings
	if err := ing.Call(ctx, "Thread", key, "Settings", nil, &got); err != nil {
		t.Fatalf("Settings(%s): %v", key, err)
	}
	return got
}

// TestLegacySendRefusedOnThreadWithAppSettings proves the Thread object itself
// refuses a legacy send when the thread carries App settings, even if a caller
// reaches its object key.
func TestLegacySendRefusedOnThreadWithAppSettings(t *testing.T) {
	h := newAppHarness(t)
	ctx, cancel := appContext(t)
	defer cancel()

	if _, err := createThread(ctx, h.client, h.sign(t, appTestSettings("t1", "s1", "sp1", "o1", 1))); err != nil {
		t.Fatalf("CreateThread: %v", err)
	}

	var out agent.SendOutput
	err := h.ing.Call(ctx, "Thread", appInternalKey("t1", "s1"), "Send", withTenantKey(appInternalKey("t1", "s1"), &agent.SendInput{
		Messages: []llm.Message{{Role: "user", Content: "hi"}},
		User:     "u1",
		Tenant:   "t1",
		Space:    "sp1",
	}), &out)
	if err == nil {
		t.Fatal("the legacy Send started a run on a App thread")
	}
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) {
		t.Fatalf("Send error = %T %v, want *restatex.HTTPError", err, err)
	}
	if httpErr.Status != http.StatusForbidden {
		t.Fatalf("Send status = %d, want 403 (body: %s)", httpErr.Status, httpErr.Debug())
	}
}

// TestCreateThreadIdempotent proves CreateThread stores the first document and
// answers a repeat of the same document with the stored version, not a second
// write.
func TestCreateThreadIdempotent(t *testing.T) {
	h := newAppHarness(t)
	ctx, cancel := appContext(t)
	defer cancel()

	raw := h.sign(t, appTestSettings("t1", "s1", "sp1", "o1", 1))

	first, err := createThread(ctx, h.client, raw)
	if err != nil {
		t.Fatalf("first CreateThread: %v", err)
	}
	if first.GetThreadId() != "s1" || first.GetSettingsVersion() != 1 {
		t.Fatalf("first CreateThread did not return the document's thread id at version 1")
	}

	second, err := createThread(ctx, h.client, raw)
	if err != nil {
		t.Fatalf("second CreateThread: %v", err)
	}
	if second.GetThreadId() != "s1" || second.GetSettingsVersion() != 1 {
		t.Fatalf("second CreateThread did not return the stored thread id at version 1")
	}

	if got := storedSettings(ctx, t, h.ing, appInternalKey("t1", "s1")); got.Version != 1 {
		t.Errorf("stored version = %d, want 1", got.Version)
	}
}

// TestCreateThreadRetryAfterSpaceMove proves a delayed retry of the original
// CreateThread document still succeeds after an update moved the space, and
// the thread keeps the newer document (R5-1).
func TestCreateThreadRetryAfterSpaceMove(t *testing.T) {
	h := newAppHarness(t)
	ctx, cancel := appContext(t)
	defer cancel()

	original := appTestSettings("t1", "s1", "sp1", "o1", 1)
	raw := h.sign(t, original)
	if _, err := createThread(ctx, h.client, raw); err != nil {
		t.Fatalf("CreateThread: %v", err)
	}
	moved := appTestSettings("t1", "s1", "sp2", "o1", 2)
	if _, err := updateThread(ctx, h.client, h.sign(t, moved)); err != nil {
		t.Fatalf("UpdateThreadSettings moving space: %v", err)
	}

	retry, err := createThread(ctx, h.client, raw)
	if err != nil {
		t.Fatalf("CreateThread retry after the space moved: %v, want idempotent success", err)
	}
	if retry.GetThreadId() != "s1" || retry.GetSettingsVersion() != 2 {
		t.Fatalf("CreateThread retry answered thread %q version %d, want s1 version 2",
			retry.GetThreadId(), retry.GetSettingsVersion())
	}
	got := storedSettings(ctx, t, h.ing, appInternalKey("t1", "s1"))
	if got.Version != 2 || got.Space != "sp2" {
		t.Fatalf("stored = version %d space %q, want version 2 space sp2", got.Version, got.Space)
	}
}

// TestUpdateReplayOfOriginalCreateRefused proves UpdateThreadSettings refuses
// a replay of the original CreateThread document after a later version was
// stored; only CreateThread's own retry is idempotent.
func TestUpdateReplayOfOriginalCreateRefused(t *testing.T) {
	h := newAppHarness(t)
	ctx, cancel := appContext(t)
	defer cancel()

	original := appTestSettings("t1", "s1", "sp1", "o1", 1)
	raw := h.sign(t, original)
	if _, err := createThread(ctx, h.client, raw); err != nil {
		t.Fatalf("CreateThread: %v", err)
	}
	moved := appTestSettings("t1", "s1", "sp2", "o1", 2)
	if _, err := updateThread(ctx, h.client, h.sign(t, moved)); err != nil {
		t.Fatalf("UpdateThreadSettings moving space: %v", err)
	}

	if _, err := updateThread(ctx, h.client, raw); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("UpdateThreadSettings replay of the original document code = %v, want FailedPrecondition (err: %v)",
			connect.CodeOf(err), err)
	}
	if got := storedSettings(ctx, t, h.ing, appInternalKey("t1", "s1")); got.Version != 2 || got.Space != "sp2" {
		t.Fatalf("stored = version %d space %q, want version 2 space sp2", got.Version, got.Space)
	}
}

// TestCreateThreadLaterVersionFollowsUpdateRules proves CreateThread with a
// version later than the stored one applies the §2.8 update rules: a loosening
// waits for the next run, a different owner is refused, and a lower or equal
// differing version is refused.
func TestCreateThreadLaterVersionFollowsUpdateRules(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}
	ctx, cancel := appContext(t)
	defer cancel()

	signer := newAppTestSigner(t)
	reg := newAppTestRegistry(t, appTestJWKS(t, signer), appTestDeploymentID, "")
	_, js := testenv.NATS(t)

	var calls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(int32) []string {
		if calls.Add(1) == 1 {
			return toolCall("noop", "{}")
		}
		return text("done")
	})
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	tool := &appNoopTool{started: started, release: release}
	run := appRunWorkflow(llmSrv, tools.NewRegistry(tool))
	run.Pub = events.NewPublisher(js)
	run.Audit = js

	ing := testenv.RestateEndpoint(t,
		restate.Reflect(run),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&agent.ThreadGate{Callers: callerauthtest.Verifier()}),
		restate.Reflect(&agent.ThreadIndexObject{}),
	)
	client := appGateway(t, reg, ing)

	sign := func(s appauth.Settings) string {
		return signer.sign(t, appSettingsTyp, appTestPayload(s))
	}
	startRun := func(s appauth.Settings) string {
		t.Helper()
		var out agent.SendOutput
		err := ing.Call(ctx, "Thread", appInternalKey(s.Tenant, s.Thread), "Send", withTenantKey(appInternalKey(s.Tenant, s.Thread), &agent.SendInput{
			Messages:        []llm.Message{{Role: "user", Content: "hi"}},
			User:            "u1",
			Tenant:          s.Tenant,
			TenantKey:       tenancy.KeyFor(s.Iss, s.Tenant),
			Model:           "test-model",
			MessageIAT:      time.Now().Unix(),
			StartLabel:      labels.Label{Level: "internal"},
			StartedSettings: s,
			AppName:         testAppName,
		}), &out)
		if err != nil {
			t.Fatalf("Send: %v", err)
		}
		return out.RunID
	}

	t.Run("loosening waits for the next run", func(t *testing.T) {
		v1 := appTestSettings("t1", "s1", "sp1", "o1", 1)
		v1.Limits.ModelCalls = 1
		if _, err := createThread(ctx, client, sign(v1)); err != nil {
			t.Fatalf("CreateThread v1: %v", err)
		}
		runID := startRun(v1)
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatalf("the tool never started: %v", ctx.Err())
		}
		v2 := v1
		v2.Version = 2
		v2.Limits.ModelCalls = 5
		created, err := createThread(ctx, client, sign(v2))
		if err != nil {
			t.Fatalf("CreateThread v2: %v", err)
		}
		if created.GetSettingsVersion() != 2 {
			t.Fatalf("CreateThread v2 answered version %d, want 2", created.GetSettingsVersion())
		}
		close(release)

		var out agent.RunOutput
		if err := waitWorkflowOutput(ctx, t, &ing, runID, &out); err != nil {
			t.Fatalf("first WorkflowOutput: %v", err)
		}
		if out.StopReason != "limit_steps" {
			t.Fatalf("first run StopReason = %q, want limit_steps", out.StopReason)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("first run model calls = %d, want 1: the raised limit waits for the next run", got)
		}

		calls.Store(0)
		runID2 := startRun(v2)
		var out2 agent.RunOutput
		if err := waitWorkflowOutput(ctx, t, &ing, runID2, &out2); err != nil {
			t.Fatalf("second WorkflowOutput: %v", err)
		}
		if out2.StopReason != "final" {
			t.Fatalf("second run StopReason = %q, want final: the raised limit applies to the next run", out2.StopReason)
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("second run model calls = %d, want 2", got)
		}
	})

	t.Run("later version with a different owner is refused", func(t *testing.T) {
		v1 := appTestSettings("t1", "s2", "sp1", "o1", 1)
		if _, err := createThread(ctx, client, sign(v1)); err != nil {
			t.Fatalf("CreateThread v1: %v", err)
		}
		v2 := appTestSettings("t1", "s2", "sp1", "o2", 2)
		_, err := createThread(ctx, client, sign(v2))
		if connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("different owner code = %v, want InvalidArgument (err: %v)", connect.CodeOf(err), err)
		}
		if got := storedSettings(ctx, t, &ing, appInternalKey("t1", "s2")); got.Version != 1 || got.Owner != "o1" {
			t.Fatalf("stored = version %d owner %q, want version 1 owner o1", got.Version, got.Owner)
		}
	})

	t.Run("lower version is refused", func(t *testing.T) {
		v2 := appTestSettings("t1", "s3", "sp1", "o1", 2)
		if _, err := createThread(ctx, client, sign(v2)); err != nil {
			t.Fatalf("CreateThread v2: %v", err)
		}
		v1 := appTestSettings("t1", "s3", "sp1", "o1", 1)
		_, err := createThread(ctx, client, sign(v1))
		if connect.CodeOf(err) != connect.CodeAlreadyExists {
			t.Fatalf("lower version code = %v, want AlreadyExists (err: %v)", connect.CodeOf(err), err)
		}
		if got := storedSettings(ctx, t, &ing, appInternalKey("t1", "s3")); got.Version != 2 {
			t.Fatalf("stored version = %d, want 2", got.Version)
		}
	})

	t.Run("equal version with different content is refused", func(t *testing.T) {
		v1 := appTestSettings("t1", "s4", "sp1", "o1", 1)
		if _, err := createThread(ctx, client, sign(v1)); err != nil {
			t.Fatalf("CreateThread v1: %v", err)
		}
		changed := v1
		changed.Limits.ModelCalls = 3
		_, err := createThread(ctx, client, sign(changed))
		if connect.CodeOf(err) != connect.CodeAlreadyExists {
			t.Fatalf("equal differing version code = %v, want AlreadyExists (err: %v)", connect.CodeOf(err), err)
		}
		if got := storedSettings(ctx, t, &ing, appInternalKey("t1", "s4")); got.Limits.ModelCalls != 5 {
			t.Fatalf("stored model_calls = %d, want 5", got.Limits.ModelCalls)
		}
	})
}

// TestUpdateSpaceMayChange proves erratum E-4 and ruling R3-3: an update
// may set, change or clear the thread's space, and a malformed non-empty space
// is refused.
func TestUpdateSpaceMayChange(t *testing.T) {
	h := newAppHarness(t)
	ctx, cancel := appContext(t)
	defer cancel()

	initial := appTestSettings("t1", "s1", "", "o1", 1)
	if _, err := createThread(ctx, h.client, h.sign(t, initial)); err != nil {
		t.Fatalf("CreateThread without a space: %v", err)
	}
	if got := storedSettings(ctx, t, h.ing, appInternalKey("t1", "s1")); got.Space != "" {
		t.Fatalf("stored space = %q, want empty", got.Space)
	}

	set := appTestSettings("t1", "s1", "spc_1", "o1", 2)
	if _, err := updateThread(ctx, h.client, h.sign(t, set)); err != nil {
		t.Fatalf("UpdateThreadSettings setting space: %v", err)
	}
	if got := storedSettings(ctx, t, h.ing, appInternalKey("t1", "s1")); got.Space != "spc_1" {
		t.Fatalf("stored space = %q, want spc_1", got.Space)
	}

	change := appTestSettings("t1", "s1", "spc_2", "o1", 3)
	if _, err := updateThread(ctx, h.client, h.sign(t, change)); err != nil {
		t.Fatalf("UpdateThreadSettings changing space: %v", err)
	}
	if got := storedSettings(ctx, t, h.ing, appInternalKey("t1", "s1")); got.Space != "spc_2" {
		t.Fatalf("stored space = %q, want spc_2", got.Space)
	}

	cleared := appTestSettings("t1", "s1", "", "o1", 4)
	if _, err := updateThread(ctx, h.client, h.signWithoutSpace(t, cleared)); err != nil {
		t.Fatalf("UpdateThreadSettings clearing space: %v", err)
	}
	if got := storedSettings(ctx, t, h.ing, appInternalKey("t1", "s1")); got.Space != "" || got.Version != 4 {
		t.Fatalf("stored = version %d space %q, want version 4 with no space", got.Version, got.Space)
	}

	bad := appTestSettings("t1", "s1", "bad space", "o1", 5)
	if _, err := updateThread(ctx, h.client, h.sign(t, bad)); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("malformed space code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
	}
	if got := storedSettings(ctx, t, h.ing, appInternalKey("t1", "s1")); got.Version != 4 {
		t.Fatalf("stored version = %d, want 4 after a refused update", got.Version)
	}
}

// TestCreateOtherTenantAlreadyExists proves App's thread id belongs to one
// tenant: a second CreateThread for the same id under another tenant is
// refused, even though the Thread object is keyed tenant/thread.
func TestCreateOtherTenantAlreadyExists(t *testing.T) {
	h := newAppHarness(t)
	ctx, cancel := appContext(t)
	defer cancel()

	if _, err := createThread(ctx, h.client, h.sign(t, appTestSettings("t1", "s1", "sp1", "o1", 1))); err != nil {
		t.Fatalf("first tenant's CreateThread: %v", err)
	}

	_, err := createThread(ctx, h.client, h.sign(t, appTestSettings("t2", "s1", "sp2", "o2", 1)))
	if code := connect.CodeOf(err); code != connect.CodeAlreadyExists {
		t.Fatalf("second tenant's CreateThread code = %v, want AlreadyExists (err: %v)", code, err)
	}
}

// TestCreateThreadRejectsUnsafeTenant proves the tenant, which still forms the
// object key, is narrowed from the contract's wider id shape to natsx.ValidID:
// a colon is valid in a signed document but not in an object key.
func TestCreateThreadRejectsUnsafeTenant(t *testing.T) {
	h := newAppHarness(t)
	ctx, cancel := appContext(t)
	defer cancel()

	settings := appTestSettings("t1", "s1", "sp1", "o1", 1)
	settings.Tenant = "t:1"

	_, err := createThread(ctx, h.client, h.sign(t, settings))
	if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
		t.Errorf("tenant with a colon: code = %v, want InvalidArgument (err: %v)", code, err)
	}
}

// TestCreateThreadLongOpaqueID proves a App thread id of the contract's full
// width, including the characters a Restate key cannot carry, is accepted and
// stored under the derived internal id.
func TestCreateThreadLongOpaqueID(t *testing.T) {
	h := newAppHarness(t)
	ctx, cancel := appContext(t)
	defer cancel()

	// 128 characters from [A-Za-z0-9._:-], with both '.' and ':'.
	threadID := "thr:" + strings.Repeat("a", 60) + "." + strings.Repeat("b", 63)
	if len(threadID) != 128 {
		t.Fatalf("test thread id is %d characters, want 128", len(threadID))
	}

	created, err := createThread(ctx, h.client, h.sign(t, appTestSettings("t1", threadID, "sp1", "o1", 1)))
	if err != nil {
		t.Fatalf("CreateThread with a 128-character id: %v", err)
	}
	if created.GetThreadId() != threadID {
		t.Fatalf("CreateThread did not return the document's thread id")
	}

	stored := storedSettings(ctx, t, h.ing, appInternalKey("t1", threadID))
	if stored.Thread != threadID {
		t.Errorf("stored App thread id does not match the document's thread")
	}
}

// TestCreateThreadRefusesOversizeID proves a thread id over the contract's 128
// characters is refused. The strict settings decoder refuses it before the
// handler sees the value, so the refusal crosses the trust boundary as
// Unauthenticated.
func TestCreateThreadRefusesOversizeID(t *testing.T) {
	h := newAppHarness(t)
	ctx, cancel := appContext(t)
	defer cancel()

	threadID := "thr:" + strings.Repeat("a", 60) + "." + strings.Repeat("b", 64)
	if len(threadID) != 129 {
		t.Fatalf("test thread id is %d characters, want 129", len(threadID))
	}

	_, err := createThread(ctx, h.client, h.sign(t, appTestSettings("t1", threadID, "sp1", "o1", 1)))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("129-character id: code = %v, want Unauthenticated (err: %v)", code, err)
	}
}

// TestUpdateLowerRefused proves a version at or below the stored one is refused
// unless it is the identical document.
func TestUpdateLowerRefused(t *testing.T) {
	h := newAppHarness(t)
	ctx, cancel := appContext(t)
	defer cancel()

	if _, err := createThread(ctx, h.client, h.sign(t, appTestSettings("t1", "s1", "sp1", "o1", 2))); err != nil {
		t.Fatalf("CreateThread: %v", err)
	}

	_, err := updateThread(ctx, h.client, h.sign(t, appTestSettings("t1", "s1", "sp1", "o1", 1)))
	if code := connect.CodeOf(err); code != connect.CodeFailedPrecondition {
		t.Fatalf("lower version code = %v, want FailedPrecondition (err: %v)", code, err)
	}

	if got := storedSettings(ctx, t, h.ing, appInternalKey("t1", "s1")); got.Version != 2 {
		t.Errorf("stored version = %d, want 2", got.Version)
	}
}

// TestUpdateIdenticalNoop proves App's outbox retry of the same signed document
// is acknowledged without rewriting the settings.
func TestUpdateIdenticalNoop(t *testing.T) {
	h := newAppHarness(t)
	ctx, cancel := appContext(t)
	defer cancel()

	raw := h.sign(t, appTestSettings("t1", "s1", "sp1", "o1", 1))
	if _, err := createThread(ctx, h.client, raw); err != nil {
		t.Fatalf("CreateThread: %v", err)
	}

	version, err := updateThread(ctx, h.client, raw)
	if err != nil {
		t.Fatalf("identical UpdateThreadSettings: %v", err)
	}
	if version != 1 {
		t.Errorf("settings_version = %d, want 1", version)
	}
}

// TestUpdateIdentityChangeRefused proves a newer document may not move a
// thread to another thread id, tenant or owner. Space is not identity (E-4).
func TestUpdateIdentityChangeRefused(t *testing.T) {
	h := newAppHarness(t)
	ctx, cancel := appContext(t)
	defer cancel()

	if _, err := createThread(ctx, h.client, h.sign(t, appTestSettings("t1", "s1", "sp1", "o1", 1))); err != nil {
		t.Fatalf("CreateThread: %v", err)
	}

	tests := []struct {
		name     string
		settings appauth.Settings
	}{
		{name: "thread", settings: appTestSettings("t1", "s2", "sp1", "o1", 2)},
		{name: "tenant", settings: appTestSettings("t2", "s1", "sp1", "o1", 2)},
		{name: "owner", settings: appTestSettings("t1", "s1", "sp1", "o2", 2)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := updateThread(ctx, h.client, h.sign(t, tc.settings))
			if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
				t.Fatalf("%s change code = %v, want InvalidArgument (err: %v)", tc.name, code, err)
			}
		})
	}

	if got := storedSettings(ctx, t, h.ing, appInternalKey("t1", "s1")); got.Version != 1 || got.Owner != "o1" {
		t.Errorf("stored settings = version %d owner %q, want version 1 owner o1", got.Version, got.Owner)
	}
}

// TestConcurrentUpdatesHighestWins proves Restate's per-key serialisation plus
// the version check always leaves the highest version, whichever update the
// cluster runs first.
func TestConcurrentUpdatesHighestWins(t *testing.T) {
	h := newAppHarness(t)
	ctx, cancel := appContext(t)
	defer cancel()

	if _, err := createThread(ctx, h.client, h.sign(t, appTestSettings("t1", "s1", "sp1", "o1", 1))); err != nil {
		t.Fatalf("CreateThread: %v", err)
	}

	versions := []uint64{3, 2}
	documents := make([]string, len(versions))
	for i, version := range versions {
		documents[i] = h.sign(t, appTestSettings("t1", "s1", "sp1", "o1", version))
	}

	errs := make([]error, len(versions))
	var wg sync.WaitGroup
	for i := range versions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = updateThread(ctx, h.client, documents[i])
		}()
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil && connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Errorf("update to version %d: %v, want success or FailedPrecondition", versions[i], err)
		}
	}
	if got := storedSettings(ctx, t, h.ing, appInternalKey("t1", "s1")); got.Version != 3 {
		t.Errorf("stored version = %d, want 3", got.Version)
	}
}

// TestDeploymentBinding proves a settings document signed for another
// deployment is refused at both RPCs, so a document leaked from one runtime
// cannot create or change a thread at another.
func TestDeploymentBinding(t *testing.T) {
	h := newAppHarness(t)
	ctx, cancel := appContext(t)
	defer cancel()

	other := appTestSettings("t1", "s1", "sp1", "o1", 1)
	other.Aud = "agent-runtime:other"
	raw := h.sign(t, other)

	if _, err := createThread(ctx, h.client, raw); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("CreateThread code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
	}
	if _, err := updateThread(ctx, h.client, raw); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("UpdateThreadSettings code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
	}
}

// TestClientCertPin proves the issuer's pinned certificate is required on top
// of the signature: another App certificate, or none, is unauthenticated.
func TestClientCertPin(t *testing.T) {
	signer := newAppTestSigner(t)
	certA, pinA := appSelfSignedClientCert(t, "app-a")
	certB, _ := appSelfSignedClientCert(t, "app-b")
	reg := newAppTestRegistry(t, appTestJWKS(t, signer), appTestDeploymentID, pinA)
	ing := appThreadsEndpoint(t)

	srv := httptest.NewUnstartedServer(apigw.New(apigw.Config{
		App:          reg,
		DeploymentID: appTestDeploymentID,
	}, nil, &ing))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	clientFor := func(cert *tls.Certificate) threadsv1connect.ThreadServiceClient {
		transport := srv.Client().Transport.(*http.Transport).Clone()
		tlsConfig := transport.TLSClientConfig.Clone()
		if cert != nil {
			tlsConfig.Certificates = []tls.Certificate{*cert}
		}
		transport.TLSClientConfig = tlsConfig
		return threadsv1connect.NewThreadServiceClient(
			&http.Client{Transport: transport, Timeout: 30 * time.Second}, srv.URL)
	}

	ctx, cancel := appContext(t)
	defer cancel()

	pinned := clientFor(&certA)
	if _, err := createThread(ctx, pinned, signer.sign(t, appSettingsTyp,
		appTestPayload(appTestSettings("t1", "s1", "sp1", "o1", 1)))); err != nil {
		t.Fatalf("CreateThread with the pinned certificate: %v", err)
	}

	for name, client := range map[string]threadsv1connect.ThreadServiceClient{
		"other certificate": clientFor(&certB),
		"no certificate":    clientFor(nil),
	} {
		raw := signer.sign(t, appSettingsTyp, appTestPayload(appTestSettings("t1", "s2", "sp1", "o1", 1)))
		if _, err := createThread(ctx, client, raw); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Errorf("%s: code = %v, want Unauthenticated (err: %v)", name, connect.CodeOf(err), err)
		}
	}
}

// appSelfSignedClientCert returns a certificate the test presents as App's
// client certificate and its sha256 pin.
func appSelfSignedClientCert(t *testing.T, name string) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create client certificate: %v", err)
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, hex.EncodeToString(sum[:])
}

// spaceControlsFixture is the shared setup for the SPC-3 tests: a Restate
// endpoint with the Run workflow and the Thread objects, a gateway for
// UpdateThreadSettings, and an appcontrols store.
type spaceControlsFixture struct {
	t      *testing.T
	ctx    context.Context
	ing    *restatex.Ingress
	client threadsv1connect.ThreadServiceClient
	store  *appcontrols.Store
	tk     tenancy.Key
	signer *appTestSigner
}

func newSpaceControlsFixture(t *testing.T, llmSrv *httptest.Server, registry *tools.Registry) *spaceControlsFixture {
	t.Helper()
	ctx, cancel := appContext(t)
	t.Cleanup(cancel)
	signer := newAppTestSigner(t)
	reg := newAppTestRegistry(t, appTestJWKS(t, signer), appTestDeploymentID, "")
	_, js := testenv.NATS(t)
	store, err := appcontrols.Open(ctx, js)
	if err != nil {
		t.Fatalf("appcontrols.Open: %v", err)
	}
	run := appRunWorkflow(llmSrv, registry)
	run.Pub = events.NewPublisher(js)
	run.Audit = js
	run.AppControls = store
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(run),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&agent.ThreadGate{Callers: callerauthtest.Verifier()}),
		restate.Reflect(&agent.ThreadIndexObject{}),
	)
	return &spaceControlsFixture{
		t:      t,
		ctx:    ctx,
		ing:    &ing,
		client: appGateway(t, reg, ing),
		store:  store,
		tk:     tenancy.KeyFor(appTestIssuer, "t1"),
		signer: signer,
	}
}

func (f *spaceControlsFixture) sign(s appauth.Settings) string {
	f.t.Helper()
	return f.signer.sign(f.t, appSettingsTyp, appTestPayload(s))
}

func (f *spaceControlsFixture) create(s appauth.Settings) {
	f.t.Helper()
	raw := f.sign(s)
	if _, err := createThread(f.ctx, f.client, raw); err != nil {
		f.t.Fatalf("CreateThread: %v", err)
	}
}

func (f *spaceControlsFixture) update(s appauth.Settings) {
	f.t.Helper()
	raw := f.sign(s)
	if _, err := updateThread(f.ctx, f.client, raw); err != nil {
		f.t.Fatalf("UpdateThreadSettings: %v", err)
	}
}

func (f *spaceControlsFixture) start(s appauth.Settings, runID string) string {
	f.t.Helper()
	var out agent.SendOutput
	err := f.ing.Call(f.ctx, "Thread", appInternalKey(s.Tenant, s.Thread), "Send", withTenantKey(appInternalKey(s.Tenant, s.Thread), &agent.SendInput{
		Messages:        []llm.Message{{Role: "user", Content: "hi"}},
		User:            "u1",
		Tenant:          s.Tenant,
		TenantKey:       f.tk,
		RunID:           runID,
		Model:           "test-model",
		MessageIAT:      time.Now().Unix(),
		StartLabel:      labels.Label{Level: "internal"},
		StartedSettings: s,
		AppName:         testAppName,
		Skills:          []authn.SkillRef{{Name: "guarded", Hash: "sha256:guarded"}},
	}), &out)
	if err != nil {
		f.t.Fatalf("Send: %v", err)
	}
	if out.RunID != runID {
		f.t.Fatalf("Send returned run %q, want %q", out.RunID, runID)
	}
	return out.RunID
}

func (f *spaceControlsFixture) stopSkill(action, space string, seq uint64) {
	f.t.Helper()
	now := time.Now().UTC()
	cmd := appauth.ControlCommand{
		Iss:             appTestIssuer,
		Tenant:          "t1",
		Action:          action,
		Reason:          "space stop",
		JTI:             "space-jti",
		Target:          appauth.ControlTarget{Kind: "skill", Name: "guarded", Space: space},
		Seq:             seq,
		Decided:         now.Unix(),
		DurationSeconds: 0,
	}
	if action == "resume" {
		cmd.Reason = ""
	}
	if _, _, err := f.store.ApplyStop(f.ctx, f.tk, cmd, now); err != nil {
		f.t.Fatalf("ApplyStop(%s, %q, seq %d): %v", action, space, seq, err)
	}
}

func (f *spaceControlsFixture) finish(runID string) agent.RunOutput {
	f.t.Helper()
	var out agent.RunOutput
	if err := waitWorkflowOutput(f.ctx, f.t, f.ing, runID, &out); err != nil {
		f.t.Fatalf("WorkflowOutput(%s): %v", runID, err)
	}
	return out
}

// modelGate pauses one scripted model call so the test can change the thread's
// space (and apply stops) between steps.
type modelGate struct {
	mu      sync.Mutex
	entered chan struct{}
	release chan struct{}
}

func (g *modelGate) arm() {
	g.mu.Lock()
	g.entered = make(chan struct{}, 1)
	g.release = make(chan struct{})
	g.mu.Unlock()
}

func (g *modelGate) wait(ctx context.Context, t *testing.T) {
	t.Helper()
	g.mu.Lock()
	entered := g.entered
	g.mu.Unlock()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatalf("model call never started: %v", ctx.Err())
	}
}

func (g *modelGate) open() {
	g.mu.Lock()
	release := g.release
	g.entered = nil
	g.release = nil
	g.mu.Unlock()
	close(release)
}

func (g *modelGate) pause() {
	g.mu.Lock()
	entered, release := g.entered, g.release
	g.mu.Unlock()
	if entered != nil {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
	}
}

// TestUpdateSpaceClearStopsMatching (SPC-3, clearing half): an S1 stop stops a
// run in S1; an update clears the space; from the next step the S1 stop no
// longer matches, while a tenant-wide stop still does.
func TestUpdateSpaceClearStopsMatching(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}
	var gate modelGate
	var calls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		calls.Store(n)
		gate.pause()
		switch n {
		case 1, 3:
			return toolCall("noop", "{}")
		default:
			return text("done")
		}
	})
	f := newSpaceControlsFixture(t, llmSrv, tools.NewRegistry(&appNoopTool{}))
	v1 := appTestSettings("t1", "s1", "sp1", "o1", 1)
	f.create(v1)
	f.stopSkill("stop", "sp1", 1)

	// An S1 stop matches a run in S1 before any model call.
	runA := f.start(v1, "run-spc-stop")
	if out := f.finish(runA); out.StopReason != "stopped_by_app" {
		t.Fatalf("S1-stopped run StopReason = %q, want stopped_by_app", out.StopReason)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("model calls = %d, want 0: the S1 stop applies at run start", got)
	}

	// Clear the space: the S1 stop no longer matches from the next step, so the
	// run proceeds to its final answer.
	f.stopSkill("resume", "sp1", 2)
	gate.arm()
	runB := f.start(v1, "run-spc-clear")
	gate.wait(f.ctx, t)
	f.stopSkill("stop", "sp1", 3)
	v2 := appTestSettings("t1", "s1", "", "o1", 2)
	f.update(v2)
	gate.open()
	if out := f.finish(runB); out.StopReason != "final" {
		t.Fatalf("cleared-space run StopReason = %q, want final: the S1 stop no longer matches", out.StopReason)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("model calls after clearing = %d, want 2", got)
	}

	// A tenant-wide stop still matches a thread with no space.
	gate.arm()
	runC := f.start(v2, "run-spc-tenant")
	gate.wait(f.ctx, t)
	f.stopSkill("stop", "", 1)
	gate.open()
	if out := f.finish(runC); out.StopReason != "stopped_by_app" {
		t.Fatalf("tenant-stopped run StopReason = %q, want stopped_by_app", out.StopReason)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("model calls = %d, want 3: the tenant stop applies at the next step", got)
	}
}

// TestSpaceMoveAppliesNextStep (SPC-3, moving half): an S2 skill stop is in
// force; a running run in S1 is not stopped; UpdateThreadSettings moves the
// thread to S2; the run is stopped at its next step; an S1 stop no longer
// matches it.
func TestSpaceMoveAppliesNextStep(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}
	var gate modelGate
	var calls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		calls.Store(n)
		gate.pause()
		if n == 1 {
			return toolCall("noop", "{}")
		}
		return text("done")
	})
	tool := &appNoopTool{}
	f := newSpaceControlsFixture(t, llmSrv, tools.NewRegistry(tool))
	v1 := appTestSettings("t1", "s1", "sp1", "o1", 1)
	f.create(v1)
	f.stopSkill("stop", "sp2", 1)

	// Running in S1 is not stopped by the S2 stop.
	gate.arm()
	runA := f.start(v1, "run-spc-move")
	gate.wait(f.ctx, t)
	v2 := appTestSettings("t1", "s1", "sp2", "o1", 2)
	f.update(v2)
	f.stopSkill("stop", "sp1", 1)
	gate.open()
	if out := f.finish(runA); out.StopReason != "stopped_by_app" {
		t.Fatalf("moved run StopReason = %q, want stopped_by_app", out.StopReason)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("model calls = %d, want 1: the run stops at the next step in S2", got)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Fatalf("tool ran %d times, want 0: the S2 skill stop refused it", got)
	}

	// Resume the S2 stop and leave the S1 stop in force: a run in S2 is not
	// matched by the old S1 stop.
	f.stopSkill("resume", "sp2", 2)
	runB := f.start(v2, "run-spc-after-move")
	if out := f.finish(runB); out.StopReason != "final" {
		t.Fatalf("run after move StopReason = %q, want final: the old S1 stop no longer matches", out.StopReason)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("model calls = %d, want 2", got)
	}
}
