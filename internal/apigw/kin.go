package apigw

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/kinauth"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// Restate names the Kin thread handlers use. They address the registered
// objects, not Go identifiers.
const (
	threadIndexService = "ThreadIndex"
	threadIndexClaim   = "Claim"
	threadIndexOwner   = "Owner"
	putSettingsHandler = "PutSettings"
)

// peerTLSKey carries the TLS connection state from the HTTP layer into the
// Connect handler. Connect's Peer exposes the address and protocol only, and
// the issuer's client-certificate pin needs the peer chain.
type peerTLSKey struct{}

// kinPeerTLS puts r.TLS in the request context for the Kin handlers.
func kinPeerTLS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			r = r.WithContext(context.WithValue(r.Context(), peerTLSKey{}, r.TLS))
		}
		next.ServeHTTP(w, r)
	})
}

// CreateThread verifies Kin's first settings document and creates the thread
// it names. The same thread id under another tenant or space is already_exists.
func (a *api) CreateThread(
	ctx context.Context,
	req *connect.Request[threadsv1.CreateThreadRequest],
) (*connect.Response[threadsv1.CreateThreadResponse], error) {
	settings, err := a.verifyKinSettings(ctx, req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	if !natsx.ValidID(settings.Tenant) {
		return nil, invalidArgument("tenant")
	}
	if !kinauth.ValidThreadID(settings.Thread) {
		return nil, invalidArgument("thread id")
	}
	if a.sender == nil {
		return nil, kinUnavailable()
	}

	// Kin's raw thread id may contain '.' and ':'; the Restate key may not. The
	// derived id is what both the index and the Thread object are keyed by, and
	// it is the only form allowed in telemetry.
	internalID := kinauth.InternalThreadID(settings.Iss, settings.Thread)
	var owner agent.ThreadOwner
	if err := a.sender.Call(ctx, threadIndexService, internalID, threadIndexClaim,
		agent.ThreadOwner{Tenant: settings.Tenant, Space: settings.Space, Thread: settings.Thread}, &owner); err != nil {
		return nil, kinIngressError(err, connect.CodeAlreadyExists,
			"the thread id already belongs to another tenant or space")
	}

	var result agent.PutResult
	key := agent.ThreadKey(tenancy.KeyFor(settings.Iss, settings.Tenant), internalID)
	if err := a.sender.Call(ctx, threadService, key, putSettingsHandler, settings, &result); err != nil {
		return nil, kinIngressError(err, connect.CodeAlreadyExists,
			"the thread already holds different settings")
	}
	return connect.NewResponse(&threadsv1.CreateThreadResponse{
		ThreadId:        settings.Thread,
		SettingsVersion: result.Version,
	}), nil
}

// UpdateThreadSettings verifies Kin's next settings document and stores it at
// the thread the index already knows. A version at or below the stored one is
// failed_precondition unless it is the identical document.
func (a *api) UpdateThreadSettings(
	ctx context.Context,
	req *connect.Request[threadsv1.UpdateThreadSettingsRequest],
) (*connect.Response[threadsv1.UpdateThreadSettingsResponse], error) {
	settings, err := a.verifyKinSettings(ctx, req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	if !kinauth.ValidThreadID(settings.Thread) {
		return nil, invalidArgument("thread id")
	}
	if a.sender == nil {
		return nil, kinUnavailable()
	}

	internalID := kinauth.InternalThreadID(settings.Iss, settings.Thread)
	var owner agent.ThreadOwner
	if err := a.sender.Call(ctx, threadIndexService, internalID, threadIndexOwner, nil, &owner); err != nil {
		// An unknown thread id names a thread that was never created.
		return nil, kinIngressError(err, connect.CodeInvalidArgument,
			"the thread id is not known")
	}
	if owner.Tenant != settings.Tenant || owner.Space != settings.Space || owner.Thread != settings.Thread {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			errors.New("the settings change the thread identity"))
	}
	if !natsx.ValidID(owner.Tenant) {
		// The index only ever stores a validated tenant; a bad one is the
		// runtime's fault, not the caller's.
		return nil, kinUnavailable()
	}

	var result agent.PutResult
	key := agent.ThreadKey(tenancy.KeyFor(settings.Iss, settings.Tenant), internalID)
	if err := a.sender.Call(ctx, threadService, key, putSettingsHandler, settings, &result); err != nil {
		return nil, kinIngressError(err, connect.CodeFailedPrecondition,
			"the settings version is not newer than the stored one")
	}
	return connect.NewResponse(&threadsv1.UpdateThreadSettingsResponse{
		SettingsVersion: result.Version,
	}), nil
}

// ShredThread refuses until the shredding control path lands.
func (a *api) ShredThread(
	context.Context,
	*connect.Request[threadsv1.ShredThreadRequest],
) (*connect.Response[threadsv1.ShredThreadResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("thread shredding is not implemented"))
}

// ShredRun refuses until the shredding control path lands.
func (a *api) ShredRun(
	context.Context,
	*connect.Request[threadsv1.ShredRunRequest],
) (*connect.Response[threadsv1.ShredRunResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("run shredding is not implemented"))
}

// settingsHandler is the Thread object's shared handler that returns the
// newest verified Kin settings. A legacy thread has none and fails closed.
const settingsHandler = "Settings"

// kinThreadIDPrefix marks the runtime's derived id for a Kin thread. A legacy
// run token must never name one: its Restate object is reachable only through
// the verified Kin message path.
const kinThreadIDPrefix = "kt_"

// legacyKinThreadRefusal is the one answer a legacy caller gets for a Kin
// thread id. It names no value from the token.
const legacyKinThreadRefusal = "the thread id is not available to this caller"

// isKinThreadID reports whether id is one of the runtime's derived Kin thread
// ids.
func isKinThreadID(id string) bool {
	return strings.HasPrefix(id, kinThreadIDPrefix)
}

// kinThreadRefused refuses a legacy path that names a Kin thread.
func kinThreadRefused() error {
	return connect.NewError(connect.CodePermissionDenied, errors.New(legacyKinThreadRefusal))
}

// kinIssuer reads iss from an unverified compact JWS and returns it only when
// the gateway's registry already trusts that issuer. It exists to route
// SendMessage between the Kin and legacy authentication paths; nothing in the
// payload is trusted until VerifyMessage has checked the signature.
func kinIssuer(reg *kinauth.Registry, raw string) string {
	if reg == nil || raw == "" || len(raw) > kinauth.MaxTokenBytes {
		return ""
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[1] == "" {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var env struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(payload, &env); err != nil || env.Iss == "" {
		return ""
	}
	if _, ok := reg.Lookup(env.Iss); !ok {
		return ""
	}
	return env.Iss
}

// kinSend verifies a Kin message token and starts one run on the thread it
// names. The check order follows README §2.4: token, thread, stored tenant,
// inputs, then the thread's ceiling. Every refusal is unauthenticated except a
// malformed request (invalid_argument) and a start label above the ceiling
// (failed_precondition).
func (a *api) kinSend(ctx context.Context, raw string, req *v1.SendMessageRequest) (*v1.SendMessageResponse, error) {
	if req.GetContinuation() != nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("approval continuation is not implemented"))
	}
	if len(req.GetMessages()) != 1 {
		return nil, invalidMessage("a Kin message carries exactly one new user message")
	}
	if err := validateMessages(req.GetMessages()); err != nil {
		return nil, err
	}
	if a.kin == nil {
		return nil, unauthenticated("Kin is not configured")
	}
	if a.sender == nil {
		return nil, kinUnavailable()
	}

	token, err := a.kin.VerifyMessage(ctx, raw, time.Now(), a.replay)
	if err != nil {
		return nil, unauthenticated("the message token was refused")
	}
	// The call token's jti is the run's mjti: one opaque id joins Kin's audit,
	// this run's events and its logs. It is not a bearer credential.
	ctx = telemetry.WithCorrelation(ctx, token.JTI)
	if req.GetThreadId() != token.Thread {
		return nil, unauthenticated("the message token was refused")
	}
	if !natsx.ValidID(token.Tenant) {
		return nil, unauthenticated("the message token was refused")
	}
	if !kinauth.ValidThreadID(token.Thread) {
		return nil, unauthenticated("the message token was refused")
	}

	tenantKey := tenancy.KeyFor(token.Iss, token.Tenant)
	internalID := kinauth.InternalThreadID(token.Iss, token.Thread)
	key := agent.ThreadKey(tenantKey, internalID)
	var stored kinauth.Settings
	if err := a.sender.Call(ctx, threadService, key, settingsHandler, nil, &stored); err != nil {
		return nil, unauthenticated("the thread was refused")
	}
	if stored.Tenant != token.Tenant {
		return nil, unauthenticated("the thread was refused")
	}
	if stored.Thread != token.Thread || stored.Iss != token.Iss {
		return nil, unauthenticated("the thread was refused")
	}

	effective := stored
	if token.SettingsVersion > stored.Version {
		effective, err = a.newerSettings(ctx, token, stored)
		if err != nil {
			return nil, err
		}
		if err := a.storeNewerSettings(ctx, key, effective); err != nil {
			return nil, err
		}
	}

	entries, err := kinInputEntries(req)
	if err != nil {
		return nil, invalidArgument("input manifest")
	}
	if len(entries) == 0 {
		if token.Inputs != "" {
			return nil, unauthenticated("the input manifest was refused")
		}
	} else {
		digest, err := kinauth.InputsDigest(entries)
		if err != nil {
			return nil, invalidArgument("input manifest")
		}
		if token.Inputs != digest {
			return nil, unauthenticated("the input manifest was refused")
		}
	}

	start := kinauth.StartLabel(entries)
	if !effective.Ceiling.Covers(start) {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			errors.New("the message's inputs are above the thread's ceiling"))
	}

	files, _, err := a.stageFiles(ctx, token.Tenant, internalID, req.GetDevFiles(), req.GetInputFiles())
	if err != nil {
		return nil, err
	}

	out := agent.SendOutput{}
	err = a.sender.Call(ctx, threadService, key, sendHandler, &agent.SendInput{
		Messages:        toLLMMessages(req.GetMessages()),
		User:            token.Sub,
		Files:           files,
		Tenant:          token.Tenant,
		TenantKey:       tenantKey,
		Space:           effective.Space,
		Label:           start.Level,
		KinThread:       true,
		MessageIAT:      token.IAT,
		MJTI:            token.JTI,
		StartLabel:      start,
		StartedSettings: effective,
		TraceContext:    telemetry.TraceContext(ctx),
	}, &out)
	if err != nil {
		return nil, senderError(err)
	}
	if !natsx.ValidID(out.RunID) {
		return nil, connect.NewError(connect.CodeInternal, errors.New("thread returned an invalid run id"))
	}
	return &v1.SendMessageResponse{RunId: out.RunID}, nil
}

// newerSettings fetches the settings a message token names when they are newer
// than the stored copy. Kin must answer a version at least as new, for the same
// thread and identity, or the message is refused (README §2.8).
func (a *api) newerSettings(ctx context.Context, token kinauth.MessageToken, stored kinauth.Settings) (kinauth.Settings, error) {
	refused := unauthenticated("the newer settings were refused")
	if a.kinClient == nil || a.kinSigner == nil || a.kinDeployment == "" {
		return kinauth.Settings{}, refused
	}
	callToken, err := kinauth.MintCall(a.kinSigner, a.kinDeployment, kinauth.RunBinding{
		Sub:    token.Sub,
		Tenant: token.Tenant,
		Thread: token.Thread,
		Space:  stored.Space,
		MJTI:   token.JTI,
		Agent:  token.Agent,
		Grant:  token.Grant,
	}, "kin-skills", "threads.settings", kinauth.Act{Kind: "runtime", Name: "agent-runtime"}, time.Now())
	if err != nil {
		return kinauth.Settings{}, refused
	}
	raw, err := a.kinClient.GetThreadSettings(ctx, callToken, token.Thread)
	if err != nil {
		return kinauth.Settings{}, refused
	}
	settings, err := a.kin.VerifySettings(ctx, raw, time.Now())
	if err != nil {
		return kinauth.Settings{}, refused
	}
	if a.kinDeployment != "" && settings.Aud != a.kinDeployment {
		return kinauth.Settings{}, refused
	}
	if settings.Iss != token.Iss ||
		settings.Thread != token.Thread ||
		settings.Tenant != stored.Tenant ||
		settings.Space != stored.Space ||
		settings.Owner != stored.Owner {
		return kinauth.Settings{}, refused
	}
	if settings.Version < token.SettingsVersion {
		return kinauth.Settings{}, refused
	}
	return settings, nil
}

// storeNewerSettings makes the settings fetched from Kin the thread's newest
// verified copy (README §2.8). The run reads the thread's settings at every
// step and takes the stricter of those and the ones it started with; without
// this, a run started under the fetched version would still be held to the
// stale stored one, so a loosening would not apply to the next run. A 409
// means the outbox already delivered this or a newer version, which is fine:
// the run then takes the stricter of the two.
func (a *api) storeNewerSettings(ctx context.Context, key string, settings kinauth.Settings) error {
	var result agent.PutResult
	err := a.sender.Call(ctx, threadService, key, putSettingsHandler, settings, &result)
	if err == nil {
		return nil
	}
	var httpErr *restatex.HTTPError
	if errors.As(err, &httpErr) && httpErr.Status == http.StatusConflict {
		return nil
	}
	return connect.NewError(connect.CodeUnavailable, errors.New("the newer settings could not be stored"))
}

// kinInputEntries is the canonical input manifest the message token commits
// to (README §11.1). An input file must carry its sha256; a dev file's is
// computed from its content.
func kinInputEntries(req *v1.SendMessageRequest) ([]kinauth.InputEntry, error) {
	entries := make([]kinauth.InputEntry, 0, len(req.GetInputFiles())+len(req.GetDevFiles()))
	for _, f := range req.GetInputFiles() {
		label, err := labels.Parse(f.GetLevel(), f.GetCompartments())
		if err != nil {
			return nil, err
		}
		entries = append(entries, kinauth.InputEntry{
			Set:    "input",
			Name:   f.GetName(),
			SHA256: f.GetSha256(),
			Label:  label,
		})
	}
	for _, f := range req.GetDevFiles() {
		label, err := labels.Parse(f.GetLevel(), f.GetCompartments())
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(f.GetContent())
		entries = append(entries, kinauth.InputEntry{
			Set:    "dev",
			Name:   f.GetName(),
			SHA256: hex.EncodeToString(sum[:]),
			Label:  label,
		})
	}
	return entries, nil
}

// verifyKinSettings checks one compact settings document and its caller. Every
// refusal is Unauthenticated and names no check: which one failed is not the
// caller's to learn.
func (a *api) verifyKinSettings(ctx context.Context, raw string) (kinauth.Settings, error) {
	if a.kin == nil {
		return kinauth.Settings{}, unauthenticated("Kin is not configured")
	}
	settings, err := a.kin.VerifySettings(ctx, raw, time.Now())
	if err != nil {
		return kinauth.Settings{}, unauthenticated("the settings document was refused")
	}
	if a.kinDeployment != "" && settings.Aud != a.kinDeployment {
		return kinauth.Settings{}, unauthenticated("the settings document was refused")
	}
	if err := a.kinClientCertOK(ctx, settings.Iss); err != nil {
		return kinauth.Settings{}, err
	}
	return settings, nil
}

// kinClientCertOK enforces the issuer's client-certificate pin, if it has one.
// The certificate is defence in depth: the signature remains the authority.
func (a *api) kinClientCertOK(ctx context.Context, iss string) error {
	issuer, ok := a.kin.Lookup(iss)
	if !ok {
		return unauthenticated("the settings document was refused")
	}
	pin := strings.ToLower(strings.ReplaceAll(issuer.ClientCertSHA256, ":", ""))
	if pin == "" {
		return nil
	}
	state, _ := ctx.Value(peerTLSKey{}).(*tls.ConnectionState)
	if state == nil || len(state.PeerCertificates) == 0 {
		return unauthenticated("Kin's client certificate is required")
	}
	sum := sha256.Sum256(state.PeerCertificates[0].Raw)
	got := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(got), []byte(pin)) != 1 {
		return unauthenticated("Kin's client certificate was refused")
	}
	return nil
}

// kinIngressError maps a Thread call failure onto a Connect code without
// forwarding the ingress body. conflict is the code for a 409: already_exists
// at CreateThread, failed_precondition at UpdateThreadSettings.
func kinIngressError(err error, conflict connect.Code, reason string) error {
	var httpErr *restatex.HTTPError
	if errors.As(err, &httpErr) {
		switch httpErr.Status {
		case http.StatusConflict:
			return connect.NewError(conflict, errors.New(reason))
		case http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusNotFound:
			return connect.NewError(connect.CodeInvalidArgument, errors.New("the thread refused the settings"))
		}
		return connect.NewError(connect.CodeUnavailable,
			fmt.Errorf("thread ingress returned %d", httpErr.Status))
	}
	return connect.NewError(connect.CodeUnavailable, errors.New("thread call failed"))
}

// kinUnavailable refuses when the gateway cannot reach the thread services.
func kinUnavailable() error {
	return connect.NewError(connect.CodeUnavailable, errors.New("the thread service is not configured"))
}
