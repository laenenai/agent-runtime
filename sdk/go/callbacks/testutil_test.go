package callbacks_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/laenenai/agent-runtime/sdk/go/callbacks"
	"github.com/laenenai/agent-runtime/sdk/go/core"

	appagentsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/agents/v1"
	appconnectionsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/connections/v1"
	appfilesv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/files/v1"
	appmemoryv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/memory/v1"
	appskillsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1"
	appthreadsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/threads/v1"
)

const (
	testIssuer     = "https://app.example"
	testDeployment = "agent-runtime:test"
	testTenant     = "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	testSub        = "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	testSpace      = "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	testThread     = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	testMJTI       = "msg_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	testAudience   = "test-audience"
)

// testKey is one Ed25519 runtime signing key and its published JWK.
type testKey struct {
	priv ed25519.PrivateKey
	kid  string
	jwk  map[string]any
}

func newTestKey(t *testing.T, kid string) testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	return testKey{
		priv: priv,
		kid:  kid,
		jwk: map[string]any{
			"kty": "OKP",
			"crv": "Ed25519",
			"kid": kid,
			"alg": "EdDSA",
			"use": "sig",
			"x":   base64.RawURLEncoding.EncodeToString(pub),
		},
	}
}

type keySource struct {
	mu   sync.Mutex
	keys []testKey
	hits atomic.Int32
	srv  *httptest.Server
}

func newKeySource(t *testing.T, keys ...testKey) *keySource {
	t.Helper()
	ks := &keySource{keys: keys}
	ks.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ks.hits.Add(1)
		ks.mu.Lock()
		keys := make([]testKey, len(ks.keys))
		copy(keys, ks.keys)
		ks.mu.Unlock()
		jwks := make([]map[string]any, 0, len(keys))
		for _, k := range keys {
			jwks = append(jwks, k.jwk)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": jwks})
	}))
	t.Cleanup(ks.srv.Close)
	return ks
}

func (ks *keySource) setKeys(keys ...testKey) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.keys = keys
}

func (ks *keySource) url() string { return ks.srv.URL }

func signEdToken(t *testing.T, key testKey, typ string, claims map[string]any) string {
	t.Helper()
	header, err := json.Marshal(map[string]any{"alg": "EdDSA", "typ": typ, "kid": key.kid})
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(key.priv, []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func callClaims(now time.Time, aud, scope string, actKind string, extra map[string]any) map[string]any {
	claims := map[string]any{
		"iss":    testDeployment,
		"aud":    aud,
		"app":    appKeyFor(testIssuer),
		"sub":    testSub,
		"tenant": testTenant,
		"space":  testSpace,
		"thread": testThread,
		"mjti":   testMJTI,
		"act":    map[string]any{"kind": actKind, "name": "agent-runtime", "hash": ""},
		"scope":  scope,
		"jti":    "call-jti-1",
		"iat":    now.Unix(),
		"exp":    now.Unix() + 60,
	}
	for k, v := range extra {
		claims[k] = v
	}
	return claims
}

func appKeyFor(iss string) string {
	return core.AppKey(iss)
}

// requestWithBearer sets the Authorization header on a Connect request.
func requestWithBearer[T any](req *connect.Request[T], token string) *connect.Request[T] {
	req.Header().Set("Authorization", "Bearer "+token)
	return req
}

// fake implements every callback service interface and counts invocations.
type fake struct {
	calls atomic.Int32

	mu        sync.Mutex
	lastClaim callbacks.Claims
	hasClaim  bool
}

func (f *fake) hit(ctx context.Context) {
	f.calls.Add(1)
	if claims, ok := callbacks.ClaimsFromContext(ctx); ok {
		f.mu.Lock()
		f.lastClaim = claims
		f.hasClaim = true
		f.mu.Unlock()
	}
}

func (f *fake) claims() (callbacks.Claims, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastClaim, f.hasClaim
}

func (f *fake) GetThreadSettings(ctx context.Context, _ *connect.Request[appthreadsv1.GetThreadSettingsRequest]) (*connect.Response[appthreadsv1.GetThreadSettingsResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appthreadsv1.GetThreadSettingsResponse{}), nil
}

func (f *fake) GetRunContext(ctx context.Context, _ *connect.Request[appagentsv1.GetRunContextRequest]) (*connect.Response[appagentsv1.GetRunContextResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appagentsv1.GetRunContextResponse{}), nil
}

func (f *fake) LandRun(ctx context.Context, _ *connect.Request[appagentsv1.LandRunRequest]) (*connect.Response[appagentsv1.LandRunResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appagentsv1.LandRunResponse{}), nil
}

func (f *fake) GetTranscriptGrant(ctx context.Context, _ *connect.Request[appagentsv1.GetTranscriptGrantRequest]) (*connect.Response[appagentsv1.GetTranscriptGrantResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appagentsv1.GetTranscriptGrantResponse{}), nil
}

func (f *fake) GetSuggestedSkills(ctx context.Context, _ *connect.Request[appskillsv1.GetSuggestedSkillsRequest]) (*connect.Response[appskillsv1.GetSuggestedSkillsResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appskillsv1.GetSuggestedSkillsResponse{}), nil
}

func (f *fake) GetStatus(ctx context.Context, _ *connect.Request[appskillsv1.GetStatusRequest]) (*connect.Response[appskillsv1.GetStatusResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appskillsv1.GetStatusResponse{}), nil
}

func (f *fake) SearchSkills(ctx context.Context, _ *connect.Request[appskillsv1.SearchSkillsRequest]) (*connect.Response[appskillsv1.SearchSkillsResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appskillsv1.SearchSkillsResponse{}), nil
}

func (f *fake) SearchMemory(ctx context.Context, _ *connect.Request[appmemoryv1.SearchMemoryRequest]) (*connect.Response[appmemoryv1.SearchMemoryResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appmemoryv1.SearchMemoryResponse{}), nil
}

func (f *fake) WriteMemory(ctx context.Context, _ *connect.Request[appmemoryv1.WriteMemoryRequest]) (*connect.Response[appmemoryv1.WriteMemoryResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appmemoryv1.WriteMemoryResponse{}), nil
}

func (f *fake) ForgetMemory(ctx context.Context, _ *connect.Request[appmemoryv1.ForgetMemoryRequest]) (*connect.Response[appmemoryv1.ForgetMemoryResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appmemoryv1.ForgetMemoryResponse{}), nil
}

func (f *fake) DocumentSearch(ctx context.Context, _ *connect.Request[appmemoryv1.DocumentSearchRequest]) (*connect.Response[appmemoryv1.DocumentSearchResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appmemoryv1.DocumentSearchResponse{}), nil
}

func (f *fake) DocumentRead(ctx context.Context, _ *connect.Request[appmemoryv1.DocumentReadRequest]) (*connect.Response[appmemoryv1.DocumentReadResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appmemoryv1.DocumentReadResponse{}), nil
}

func (f *fake) SpaceSearch(ctx context.Context, _ *connect.Request[appmemoryv1.SpaceSearchRequest]) (*connect.Response[appmemoryv1.SpaceSearchResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appmemoryv1.SpaceSearchResponse{}), nil
}

func (f *fake) GetFileLink(ctx context.Context, _ *connect.Request[appfilesv1.GetFileLinkRequest]) (*connect.Response[appfilesv1.GetFileLinkResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appfilesv1.GetFileLinkResponse{}), nil
}

func (f *fake) GetOutputGrant(ctx context.Context, _ *connect.Request[appfilesv1.GetOutputGrantRequest]) (*connect.Response[appfilesv1.GetOutputGrantResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appfilesv1.GetOutputGrantResponse{}), nil
}

func (f *fake) ReportJobResult(ctx context.Context, _ *connect.Request[appfilesv1.ReportJobResultRequest]) (*connect.Response[appfilesv1.ReportJobResultResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appfilesv1.ReportJobResultResponse{}), nil
}

func (f *fake) ReportConnectCompleted(ctx context.Context, _ *connect.Request[appconnectionsv1.ReportConnectCompletedRequest]) (*connect.Response[appconnectionsv1.ReportConnectCompletedResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appconnectionsv1.ReportConnectCompletedResponse{}), nil
}

func (f *fake) ReportSecretOutdated(ctx context.Context, _ *connect.Request[appconnectionsv1.ReportSecretOutdatedRequest]) (*connect.Response[appconnectionsv1.ReportSecretOutdatedResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appconnectionsv1.ReportSecretOutdatedResponse{}), nil
}

func (f *fake) ListCommandsSince(ctx context.Context, _ *connect.Request[appthreadsv1.ListCommandsSinceRequest]) (*connect.Response[appthreadsv1.ListCommandsSinceResponse], error) {
	f.hit(ctx)
	return connect.NewResponse(&appthreadsv1.ListCommandsSinceResponse{}), nil
}
