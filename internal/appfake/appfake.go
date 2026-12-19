// Package appfake is an in-process App for the runtime's contract tests. It
// signs the objects App signs with a real ES256 key, publishes the matching
// JWKS, and serves the one App endpoint the runtime calls in R1:
// GetThreadSettings. It is a test double, never part of the runtime binary.
package appfake

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"

	agentsv1 "github.com/laenenai/agent-runtime/gen/go/app/agents/v1"
	agentsv1connect "github.com/laenenai/agent-runtime/gen/go/app/agents/v1/v1connect"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/sdk/go/core"
)

// The typ values and App identifiers this fake speaks. They mirror the
// contract's constants; appauth deliberately keeps its copies unexported.
const (
	typThreadSettings = "app-thread-settings+jwt"
	typMessage        = "app-message+jwt"
	typApproval       = "app-approval+jwt"
	typControl        = "app-control+jwt"
	typWatch          = "app-watch+jwt" //nolint:gosec // a JWT typ header value, not a credential
	typCall           = "runtime-call+jwt"

	appSkillsAud         = "kin-skills"
	scopeThreadsSettings = "threads.settings"

	jwksPath             = "/.well-known/jwks.json"
	getThreadSettingsRPC = "/app.threads.v1.ThreadSettingsDelivery/GetThreadSettings"
	getThreadSettings    = "GetThreadSettings"

	// callMaxLife is the contract's longest call-token lifetime (§2.5, §2.7).
	callMaxLife = 60 * time.Second
)

// Options configures one fake App. RuntimeJWKSURL is where the fake fetches the
// runtime's keys to verify call tokens; when it is empty every
// GetThreadSettings call is refused. Clock is the fake's view of now; nil
// means time.Now.
type Options struct {
	Iss            string
	DeploymentID   string
	RuntimeJWKSURL string
	Clock          func() time.Time
}

// Call is one request the runtime made to the fake: the App RPC name, the
// scope and app claim the call token carried if it parsed, and the W3C trace
// context it sent.
type Call struct {
	Method, Scope string
	App           string
	Traceparent   string
	Tracestate    string
}

// App is the fake server and its signing state. It is safe for concurrent use.
type App struct {
	opts   Options
	server *httptest.Server
	signer *core.Signer
	kid    string
	jwks   []byte
	appKey string

	mu       sync.Mutex
	settings map[string]string
	calls    []Call
	down     bool
	// signals are the ReportRunSignal requests received, in arrival order,
	// with the scope, sig and sseq of each call token.
	signals []Signal
	// seqs is the last seq Control used per command scope, and cmds counts
	// signed commands so every jti is unique.
	seqs map[string]uint64
	cmds uint64
}

// Signal is one ReportRunSignal request the fake received (§17) and the claims
// of the call token that came with it. The fake answers as the contract's
// receiver does: DUPLICATE for a known signal_id, STALE for a seq not greater
// than the last applied for the run, ACCEPTED otherwise.
type Signal struct {
	Req    *agentsv1.ReportRunSignalRequest
	Scope  string
	Sig    string
	SSeq   uint64
	MJTI   string
	Result agentsv1.ReportRunSignalResponse_Result
	// At is when the fake received the request.
	At time.Time
	// Traceparent and Tracestate are the request's W3C trace headers.
	Traceparent, Tracestate string
}

// Start runs a fake App until the test finishes. The ES256 key is generated
// fresh for every test, so one test's tokens never verify in another.
func Start(t *testing.T, opts Options) *App {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("appfake: generate ES256 key: %v", err)
	}
	signer, err := core.NewSigner(key, "app-fake")
	if err != nil {
		t.Fatalf("appfake: create signer: %v", err)
	}
	k := &App{
		opts:     opts,
		signer:   signer,
		kid:      signer.KeyID(),
		appKey:   tenancy.IssuerKeyFor(opts.Iss).String(),
		settings: make(map[string]string),
	}
	k.jwks, err = json.Marshal(signer.JWKS())
	if err != nil {
		t.Fatalf("appfake: marshal JWKS: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc(jwksPath, k.handleJWKS)
	mux.HandleFunc(getThreadSettingsRPC, k.handleGetThreadSettings)
	signalsPath, signalsHandler := agentsv1connect.NewRunSignalsHandler(runSignalsHandler{k})
	mux.Handle(signalsPath, signalsHandler)
	k.server = httptest.NewServer(mux)
	t.Cleanup(k.server.Close)
	return k
}

// JWKSURL is the key set a runtime registry pins for this issuer.
func (k *App) JWKSURL() string { return k.server.URL + jwksPath }

// Endpoint is App's service-caller base URL.
func (k *App) Endpoint() string { return k.server.URL }

// RegistryEntry is the issuer configuration the runtime loads: the fake is a dev
// issuer with every capability pointing at itself, and binds to its deployment.
func (k *App) RegistryEntry() appauth.Issuer {
	endpoint := func(aud string) appauth.Endpoint {
		return appauth.Endpoint{URL: k.Endpoint(), Audience: aud}
	}
	return appauth.Issuer{
		Iss:          k.opts.Iss,
		JWKSURL:      k.JWKSURL(),
		DeploymentID: k.opts.DeploymentID,
		Dev:          true,
		Capabilities: map[appauth.Capability]appauth.Endpoint{
			appauth.CapContext:     endpoint(appSkillsAud),
			appauth.CapSkills:      endpoint("skills-aud"),
			appauth.CapMemory:      endpoint("memory-aud"),
			appauth.CapLanding:     endpoint("landing-aud"),
			appauth.CapSignals:     endpoint("signals-aud"),
			appauth.CapConnections: endpoint("connections-aud"),
			appauth.CapJobs:        endpoint("jobs-aud"),
			appauth.CapFiles:       endpoint("files-aud"),
			appauth.CapRestore:     endpoint("restore-aud"),
		},
	}
}

// SetSettings makes raw the document served for thread. It is served exactly
// as stored, so a test can put any document (valid or not) behind the call.
func (k *App) SetSettings(thread, raw string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.settings[thread] = raw
}

// Calls returns every GetThreadSettings request the fake has seen, oldest
// first. The slice is a copy.
func (k *App) Calls() []Call {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]Call(nil), k.calls...)
}

// Down makes every endpoint answer 503, or starts serving again.
func (k *App) Down(down bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.down = down
}

// SignSettings signs s as a thread-settings document. An empty Iss or Aud
// falls back to the fake's configuration, while a caller that sets them can
// deliberately sign a document for another deployment or issuer.
func (k *App) SignSettings(s appauth.Settings) string {
	iss, aud := s.Iss, s.Aud
	if iss == "" {
		iss = k.opts.Iss
	}
	if aud == "" {
		aud = k.opts.DeploymentID
	}
	doc := map[string]any{
		"iss":              iss,
		"aud":              aud,
		"iat":              s.IAT,
		"thread":           s.Thread,
		"tenant":           s.Tenant,
		"space":            s.Space,
		"owner":            s.Owner,
		"settings_version": s.Version,
		"ceiling": map[string]any{
			"level":        s.Ceiling.Level,
			"compartments": s.Ceiling.Compartments,
		},
		"limits": map[string]any{
			"model_calls":           s.Limits.ModelCalls,
			"seconds":               s.Limits.Seconds,
			"max_approvals_per_run": s.Limits.MaxApprovalsPerRun,
			"max_run_seconds":       s.Limits.MaxRunSeconds,
		},
		"approval_wait_seconds": s.ApprovalWaitSeconds,
		"approval_hold_seconds": s.ApprovalHoldSeconds,
		"model_policy": map[string]any{
			"allowed_classes": s.ModelPolicy.AllowedClasses,
			"allowed_models":  s.ModelPolicy.AllowedModels,
		},
	}
	if s.Ctx != nil {
		doc["ctx"] = s.Ctx
	}
	return k.sign(typThreadSettings, doc)
}

// SignMessage signs m as a message token. A message token does not carry aud
// in its Go form, so the fake adds the configured deployment id. The messages
// claim is always present, as the contract requires for every app.
func (k *App) SignMessage(m appauth.MessageToken) string {
	iss := m.Iss
	if iss == "" {
		iss = k.opts.Iss
	}
	claims := map[string]any{
		"iss":              iss,
		"aud":              k.opts.DeploymentID,
		"sub":              m.Sub,
		"tenant":           m.Tenant,
		"thread":           m.Thread,
		"settings_version": m.SettingsVersion,
		"messages":         m.Messages,
		"jti":              m.JTI,
		"iat":              m.IAT,
		"exp":              m.EXP,
	}
	if m.Inputs != "" {
		claims["inputs"] = m.Inputs
	}
	if m.Outputs != "" {
		claims["outputs"] = m.Outputs
	}
	if m.Agent != "" {
		claims["agent"] = m.Agent
	}
	if m.Grant != "" {
		claims["grant"] = m.Grant
	}
	if m.Ctx != nil {
		claims["ctx"] = m.Ctx
	}
	return k.sign(typMessage, claims)
}

// SignMessageClaims signs claims as a message token, filling iss and aud when
// absent. Tests use it to omit a required member or add an unknown one.
func (k *App) SignMessageClaims(claims map[string]any) string {
	return k.signWithDefaults(typMessage, claims)
}

// SignWatch signs a watch token for WatchRun. Missing Iss is filled in from the
// fake's configuration; the audience is always the fake's deployment id.
func (k *App) SignWatch(w appauth.WatchToken) string {
	iss := w.Iss
	if iss == "" {
		iss = k.opts.Iss
	}
	return k.sign(typWatch, map[string]any{
		"iss":    iss,
		"aud":    k.opts.DeploymentID,
		"tenant": w.Tenant,
		"run":    w.Run,
		"jti":    w.JTI,
		"iat":    w.IAT,
		"exp":    w.EXP,
	})
}

// SignControl signs an R3 control command. Missing iss and aud are filled in
// from the fake's configuration; every other claim is the caller's.
func (k *App) SignControl(claims map[string]any) string {
	return k.SignControlAs(typControl, claims)
}

// SignControlAs signs a control command under an explicit typ. Tests use it to
// present a control-shaped object at another endpoint (NAM-2); missing iss and
// aud are filled in from the fake's configuration.
func (k *App) SignControlAs(typ string, claims map[string]any) string {
	return k.signWithDefaults(typ, claims)
}

// SignApproval signs an R3 approval command. Missing iss and aud are filled in
// from the fake's configuration; every other claim is the caller's.
func (k *App) SignApproval(claims map[string]any) string {
	return k.SignApprovalAs(typApproval, claims)
}

// SignApprovalAs signs an approval command under an explicit typ. Tests use it
// to present an approval-shaped object at another endpoint (NAM-2); missing iss
// and aud are filled in from the fake's configuration.
func (k *App) SignApprovalAs(typ string, claims map[string]any) string {
	return k.signWithDefaults(typ, claims)
}

// signWithDefaults copies claims and adds the envelope members App always
// controls, so a test only spells out the command's own members.
func (k *App) signWithDefaults(typ string, claims map[string]any) string {
	doc := make(map[string]any, len(claims)+2)
	for name, value := range claims {
		doc[name] = value
	}
	if _, ok := doc["iss"]; !ok {
		doc["iss"] = k.opts.Iss
	}
	if _, ok := doc["aud"]; !ok {
		doc["aud"] = k.opts.DeploymentID
	}
	return k.sign(typ, doc)
}

// sign signs claims with the SDK core's Signer: alg ES256 and typ, with the
// fake's kid. The fake builds every payload itself, so the only failure here
// is a claims or size refusal; an empty string means the test's own signature
// check will fail loudly.
func (k *App) sign(typ string, claims any) string {
	raw, err := k.signer.Sign(typ, claims)
	if err != nil {
		return ""
	}
	return raw
}

// Bounds on the fake's own reads. They keep a malformed test request from
// growing memory without limit.
const (
	maxRequestBytes = 1 << 20
	maxJWKSBytes    = 1 << 20
	fetchTimeout    = 5 * time.Second
)

// isDown reports whether every endpoint should answer 503.
func (k *App) isDown() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.down
}

// now is the fake's clock, injectable so the tests can exercise the call
// token's time bounds without sleeping.
func (k *App) now() time.Time {
	if k.opts.Clock != nil {
		return k.opts.Clock()
	}
	return time.Now()
}

// record appends one observed GetThreadSettings call.
func (k *App) record(call Call) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls = append(k.calls, call)
}

// handleJWKS serves the ES256 public key the runtime registry pins.
func (k *App) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	if k.isDown() {
		http.Error(w, "appfake: down", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(k.jwks)
}

// handleGetThreadSettings is App's only R1 endpoint. It refuses anything but
// POST, a body that is not a thread request, a call token that does not verify
// against the runtime's JWKS, and a thread the test has not set.
func (k *App) handleGetThreadSettings(w http.ResponseWriter, r *http.Request) {
	if k.isDown() {
		http.Error(w, "appfake: down", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "appfake: method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		ThreadID string `json:"thread_id"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, maxRequestBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.ThreadID == "" {
		http.Error(w, "appfake: invalid_argument", http.StatusBadRequest)
		return
	}

	scope, appClaim, ok := k.verifyCall(r.Context(), r.Header.Get("Authorization"), req.ThreadID)
	k.record(Call{
		Method:      getThreadSettings,
		Scope:       scope,
		App:         appClaim,
		Traceparent: r.Header.Get("traceparent"),
		Tracestate:  r.Header.Get("tracestate"),
	})
	if !ok {
		http.Error(w, "appfake: unauthenticated", http.StatusUnauthorized)
		return
	}

	k.mu.Lock()
	raw, found := k.settings[req.ThreadID]
	k.mu.Unlock()
	if !found {
		http.Error(w, "appfake: not_found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"settings": raw})
}

// callHeader is the part of a call token's protected header the fake checks.
type callHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// verifyCall checks a Bearer call token the way App does: EdDSA against the
// runtime's pinned JWKS, typ runtime-call+jwt, and every §2.5, §2.7 and §2.9
// claim rule for a kin-skills GetThreadSettings call. It returns the scope it
// read for Calls, and whether the request may proceed.
func (k *App) verifyCall(ctx context.Context, authorization, thread string) (string, string, bool) {
	const prefix = "Bearer "
	if !strings.HasPrefix(authorization, prefix) {
		return "", "", false
	}
	raw := strings.TrimSpace(strings.TrimPrefix(authorization, prefix))
	if raw == "" || k.opts.RuntimeJWKSURL == "" {
		return "", "", false
	}

	hdr, ok := parseCallHeader(raw)
	if !ok || hdr.Alg != string(jose.EdDSA) || hdr.Typ != typCall || hdr.Kid == "" {
		return "", "", false
	}
	signed, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil || len(signed.Signatures) != 1 {
		return "", "", false
	}
	keys, err := k.runtimeKeys(ctx)
	if err != nil {
		return "", "", false
	}
	var payload []byte
	for _, key := range keys.Key(hdr.Kid) {
		if key.Key == nil {
			continue
		}
		if verified, err := signed.Verify(key); err == nil {
			payload = verified
			break
		}
	}
	if payload == nil {
		return "", "", false
	}

	var claims callClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", "", false
	}
	if !callClaimsOK(claims, k.appKey, k.opts.DeploymentID, thread, k.now()) {
		return claims.Scope, claims.App, false
	}
	return claims.Scope, claims.App, true
}

// callClaimsOK applies the call-token claim rules the fake can check without
// App's registry: issuer, app, audience, scope, run binding, thread binding, the
// actor for kin-skills, and the §2.7 time bounds.
func callClaimsOK(claims callClaims, appKey, deploymentID, thread string, now time.Time) bool {
	if claims.Iss != deploymentID {
		return false
	}
	if claims.App != appKey {
		return false
	}
	if claims.Aud != appSkillsAud || claims.Scope != scopeThreadsSettings {
		return false
	}
	if claims.Sub == "" || claims.Tenant == "" || claims.Mjti == "" || claims.Jti == "" {
		return false
	}
	if claims.Thread != thread {
		return false
	}
	// kin-skills accepts only the runtime actor, with no skill hash (§2.6).
	if claims.Act.Kind != "runtime" || claims.Act.Name != "agent-runtime" || claims.Act.Hash != "" {
		return false
	}

	issuedAt := time.Unix(claims.Iat, 0)
	expiresAt := time.Unix(claims.Exp, 0)
	if issuedAt.After(now.Add(appauth.Leeway)) {
		return false
	}
	if expiresAt.Sub(issuedAt) > callMaxLife {
		return false
	}
	return !now.After(expiresAt.Add(appauth.Leeway))
}

// callClaims is the verified call token's claim view.
type callClaims struct {
	Iss    string `json:"iss"`
	Aud    string `json:"aud"`
	App    string `json:"app"`
	Sub    string `json:"sub"`
	Tenant string `json:"tenant"`
	Thread string `json:"thread"`
	Mjti   string `json:"mjti"`
	Jti    string `json:"jti"`
	Scope  string `json:"scope"`
	Iat    int64  `json:"iat"`
	Exp    int64  `json:"exp"`
	Act    struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
		Hash string `json:"hash"`
	} `json:"act"`
}

// parseCallHeader decodes the compact token's protected header without
// verifying it. Only the unverified header is read here; the payload is
// trusted only after the signature check.
func parseCallHeader(raw string) (callHeader, bool) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] == "" {
		return callHeader{}, false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return callHeader{}, false
	}
	var hdr callHeader
	if err := json.Unmarshal(decoded, &hdr); err != nil {
		return callHeader{}, false
	}
	return hdr, true
}

// runtimeKeys fetches the runtime's JWKS for this request. The fake does not
// cache it: tests are short-lived, and a stale key would hide a rotation bug.
func (k *App) runtimeKeys(ctx context.Context) (jose.JSONWebKeySet, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.opts.RuntimeJWKSURL, nil)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	client := &http.Client{
		Timeout: fetchTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	res, err := client.Do(req)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return jose.JSONWebKeySet{}, fmt.Errorf("appfake: runtime JWKS status %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxJWKSBytes+1))
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	if len(body) > maxJWKSBytes {
		return jose.JSONWebKeySet{}, errors.New("appfake: runtime JWKS is too large")
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(body, &set); err != nil {
		return jose.JSONWebKeySet{}, err
	}
	if len(set.Keys) == 0 {
		return jose.JSONWebKeySet{}, errors.New("appfake: runtime JWKS publishes no keys")
	}
	return set, nil
}

// runSignalsHandler is the fake's app.agents.v1.RunSignals service. It reads
// the call token's claims without verifying its signature: the runtime's
// conformance tests check what the runtime sent, not the app's verifier.
type runSignalsHandler struct{ k *App }

func (h runSignalsHandler) ReportRunSignal(_ context.Context, req *connect.Request[agentsv1.ReportRunSignalRequest]) (*connect.Response[agentsv1.ReportRunSignalResponse], error) {
	var claims struct {
		Scope string `json:"scope"`
		Sig   string `json:"sig"`
		SSeq  uint64 `json:"sseq"`
		MJTI  string `json:"mjti"`
	}
	token := strings.TrimPrefix(req.Header().Get("Authorization"), "Bearer ")
	if parts := strings.Split(token, "."); len(parts) == 3 {
		if raw, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			_ = json.Unmarshal(raw, &claims)
		}
	}
	h.k.mu.Lock()
	defer h.k.mu.Unlock()
	if h.k.down {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("down"))
	}
	result := agentsv1.ReportRunSignalResponse_RESULT_ACCEPTED
	var last uint64
	for _, prev := range h.k.signals {
		if prev.Req.GetRunId() != req.Msg.GetRunId() || prev.Result == agentsv1.ReportRunSignalResponse_RESULT_STALE {
			continue
		}
		if prev.Req.GetSignalId() == req.Msg.GetSignalId() {
			result = agentsv1.ReportRunSignalResponse_RESULT_DUPLICATE
		}
		last = max(last, prev.Req.GetSeq())
	}
	if result == agentsv1.ReportRunSignalResponse_RESULT_ACCEPTED && req.Msg.GetSeq() <= last {
		result = agentsv1.ReportRunSignalResponse_RESULT_STALE
	}
	h.k.signals = append(h.k.signals, Signal{
		Req: req.Msg, Scope: claims.Scope, Sig: claims.Sig, SSeq: claims.SSeq, MJTI: claims.MJTI, Result: result,
		At: time.Now(), Traceparent: req.Header().Get("traceparent"), Tracestate: req.Header().Get("tracestate"),
	})
	return connect.NewResponse(&agentsv1.ReportRunSignalResponse{Result: result}), nil
}

// Signals returns the ReportRunSignal requests received for run, in arrival
// order.
func (k *App) Signals(run string) []Signal {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []Signal
	for _, s := range k.signals {
		if s.Req.GetRunId() == run {
			out = append(out, s)
		}
	}
	return out
}

// AllSignals returns every ReportRunSignal request received, in arrival order.
func (k *App) AllSignals() []Signal {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]Signal(nil), k.signals...)
}
