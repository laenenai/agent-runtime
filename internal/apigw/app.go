package apigw

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"connectrpc.com/connect"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appclient"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/heldstate"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/modelcatalog"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/outputgrant"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runkeys"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// Restate names the App thread handlers use. They address the registered
// objects, not Go identifiers. The handlers that change state
// (ThreadIndex/Claim, Thread/CreateThread, Thread/PutSettings) are
// ingress-private and reached through the signed ThreadGate (agent.CallClaim,
// agent.CallCreateThread, agent.CallPutSettings).
const (
	threadIndexService  = "ThreadIndex"
	threadIndexOwner    = "Owner"
	capabilitiesHandler = "Capabilities"
)

// peerTLSKey carries the TLS connection state from the HTTP layer into the
// Connect handler. Connect's Peer exposes the address and protocol only, and
// the issuer's client-certificate pin needs the peer chain.
type peerTLSKey struct{}

// appPeerTLS puts r.TLS in the request context for the App handlers.
func appPeerTLS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			r = r.WithContext(context.WithValue(r.Context(), peerTLSKey{}, r.TLS))
		}
		next.ServeHTTP(w, r)
	})
}

// CreateThread verifies App's first settings document and creates the thread
// it names. The same thread id under another tenant is already_exists.
func (a *api) CreateThread(
	ctx context.Context,
	req *connect.Request[threadsv1.CreateThreadRequest],
) (*connect.Response[threadsv1.CreateThreadResponse], error) {
	settings, issuer, err := a.verifyAppSettings(ctx, req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	if !natsx.ValidID(settings.Tenant) {
		return nil, invalidArgument("tenant")
	}
	if !appauth.ValidThreadID(settings.Thread) {
		return nil, invalidArgument("thread id")
	}
	if a.sender == nil {
		return nil, appUnavailable()
	}

	// The capability snapshot is taken at CreateThread (design §9a). Holding
	// needs both signals and landing; an app missing either is refused a
	// positive approval_hold_seconds (design §12.1).
	snapshot := issuer.SnapshotCapabilities()
	if settings.ApprovalHoldSeconds > 0 && !appauth.CapabilitiesAllowHold(snapshot) {
		return nil, holdUnavailable()
	}

	// App's raw thread id may contain '.' and ':'; the Restate key may not. The
	// derived id is what both the index and the Thread object are keyed by, and
	// it is the only form allowed in telemetry.
	internalID := appauth.InternalThreadID(settings.Iss, settings.Thread)
	if err := a.checkThreadEnded(ctx, tenancy.IssuerKeyFor(settings.Iss), internalID); err != nil {
		return nil, err
	}
	var owner agent.ThreadOwner
	if err := agent.CallClaim(ctx, a.sender, internalID,
		agent.ThreadOwner{Tenant: settings.Tenant, Thread: settings.Thread}, &owner); err != nil {
		return nil, appGateError(err, connect.CodeAlreadyExists,
			"the thread id already belongs to another tenant")
	}

	var result agent.PutResult
	key := agent.ThreadKey(tenancy.KeyFor(settings.Iss, settings.Tenant), internalID)
	if err := agent.CallCreateThread(ctx, a.sender, key, agent.CreateThreadInput{
		Settings:     settings,
		Capabilities: snapshot,
	}, &result); err != nil {
		return nil, appGateError(err, connect.CodeAlreadyExists,
			"the thread already holds different settings")
	}
	if err := a.recordSettingsEnvelope(ctx, tenancy.KeyFor(settings.Iss, settings.Tenant), req.Msg.GetSettings()); err != nil {
		return nil, err
	}
	response := &threadsv1.CreateThreadResponse{
		ThreadId:        settings.Thread,
		SettingsVersion: result.Version,
	}
	if len(result.Capabilities) > 0 {
		names := make([]string, 0, len(result.Capabilities))
		for c := range result.Capabilities {
			names = append(names, string(c))
		}
		sort.Strings(names)
		response.Capabilities = make([]*threadsv1.CapabilityGrant, 0, len(names))
		for _, name := range names {
			ep := result.Capabilities[appauth.Capability(name)]
			response.Capabilities = append(response.Capabilities, &threadsv1.CapabilityGrant{
				Name:     name,
				Endpoint: ep.URL,
				Audience: ep.Audience,
			})
		}
	}
	return connect.NewResponse(response), nil
}

// UpdateThreadSettings verifies App's next settings document and stores it at
// the thread the index already knows. A version at or below the stored one is
// failed_precondition unless it is the identical document.
func (a *api) UpdateThreadSettings(
	ctx context.Context,
	req *connect.Request[threadsv1.UpdateThreadSettingsRequest],
) (*connect.Response[threadsv1.UpdateThreadSettingsResponse], error) {
	settings, issuer, err := a.verifyAppSettings(ctx, req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	if !appauth.ValidThreadID(settings.Thread) {
		return nil, invalidArgument("thread id")
	}
	if a.sender == nil {
		return nil, appUnavailable()
	}

	internalID := appauth.InternalThreadID(settings.Iss, settings.Thread)
	if err := a.checkThreadEnded(ctx, tenancy.IssuerKeyFor(settings.Iss), internalID); err != nil {
		return nil, err
	}
	var owner agent.ThreadOwner
	if err := a.sender.Call(ctx, threadIndexService, internalID, threadIndexOwner, nil, &owner); err != nil {
		// An unknown thread id names a thread that was never created.
		return nil, appIngressError(err, connect.CodeInvalidArgument,
			"the thread id is not known")
	}
	if owner.Tenant != settings.Tenant || owner.Thread != settings.Thread {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			errors.New("the settings change the thread identity"))
	}
	if !natsx.ValidID(owner.Tenant) {
		// The index only ever stores a validated tenant; a bad one is the
		// runtime's fault, not the caller's.
		return nil, appUnavailable()
	}

	key := agent.ThreadKey(tenancy.KeyFor(settings.Iss, settings.Tenant), internalID)
	var snapshot map[appauth.Capability]appauth.Endpoint
	if err := a.sender.Call(ctx, threadService, key, capabilitiesHandler, nil, &snapshot); err != nil {
		return nil, appIngressError(err, connect.CodeFailedPrecondition,
			"the thread settings are unavailable")
	}
	// The live issuer entry tightens the thread's snapshot (design §12.2). A
	// capability that was turned on after CreateThread is not in the snapshot,
	// and one removed or suspended is absent from the effective set; holding
	// needs both signals and landing in that set (design §12.1).
	effective := appauth.EffectiveCapabilities(snapshot, issuer)
	if settings.ApprovalHoldSeconds > 0 && !appauth.CapabilitiesAllowHold(effective) {
		return nil, holdUnavailable()
	}

	var result agent.PutResult
	if err := agent.CallPutSettings(ctx, a.sender, key, settings, &result); err != nil {
		return nil, appGateError(err, connect.CodeFailedPrecondition,
			"the settings version is not newer than the stored one")
	}
	if err := a.recordSettingsEnvelope(ctx, tenancy.KeyFor(settings.Iss, settings.Tenant), req.Msg.GetSettings()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&threadsv1.UpdateThreadSettingsResponse{
		SettingsVersion: result.Version,
	}), nil
}

// appThreadService is the App-facing ThreadService implementation. It embeds
// api so the app protocol and the legacy v1 service can each have their own
// ListModels (the legacy one on api serves laenenai.agentruntime.v1).
type appThreadService struct{ *api }

// ListModels returns the deployment's model catalog: every allowlisted model in
// configuration order with its class, context window and availability, plus the
// default model. It is deployment info and carries no tenant data, so the issuer
// is identified by the verified peer certificate alone and appClientCertOK
// enforces its pin; no signed object is needed, and neither issuer capabilities
// nor a thread's model_policy narrow the list.
//
// The gateway remembers the last catalog document it read. A missing, invalid
// or stale catalog falls back to that document's names, classes and default
// model, with every model marked unavailable and catalog_stale=true, so rolling
// deploys do not flip between runtime and gateway configurations. Only when no
// catalog document has ever been read does it fall back to this gateway's own
// MODELS/MODEL_CLASSES configuration (also unavailable and stale); an
// unreachable KV store is unavailable. Unclassified models are never returned as
// MODEL_CLASS_UNSPECIFIED.
func (a *appThreadService) ListModels(
	ctx context.Context,
	req *connect.Request[threadsv1.ListModelsRequest],
) (*connect.Response[threadsv1.ListModelsResponse], error) {
	if err := a.authorizeListModels(ctx, req.Peer().Addr); err != nil {
		return nil, err
	}
	doc, stale, err := modelcatalog.NewReader(a.js, nil).Read(ctx)
	if err != nil {
		if !errors.Is(err, modelcatalog.ErrNotFound) && !errors.Is(err, modelcatalog.ErrInvalid) {
			return nil, connect.NewError(connect.CodeUnavailable, errors.New("the model catalog is unavailable"))
		}
		return connect.NewResponse(a.staleModelList(a.lastCatalogDocument())), nil
	}
	a.rememberCatalog(doc)
	if stale {
		return connect.NewResponse(a.staleModelList(a.lastCatalogDocument())), nil
	}
	models := make([]*threadsv1.ModelInfo, 0, len(doc.Models))
	for _, m := range doc.Models {
		class, ok := modelClassProto(m.Class)
		if !ok {
			continue
		}
		models = append(models, &threadsv1.ModelInfo{
			Name:          m.Name,
			Class:         class,
			ContextWindow: int64(m.ContextWindow),
			Available:     m.Available,
		})
	}
	defaultModel := doc.DefaultModel
	if defaultModel == "" {
		defaultModel = a.defaultModel
	}
	return connect.NewResponse(&threadsv1.ListModelsResponse{
		Models:       models,
		DefaultModel: defaultModel,
	}), nil
}

// rememberCatalog stores a copy of the catalog document ListModels just read so
// later missing, invalid or stale reads can fall back to the same names,
// classes and default.
func (a *api) rememberCatalog(doc modelcatalog.Document) {
	doc.Models = append([]modelcatalog.Model(nil), doc.Models...)
	a.catalogMu.Lock()
	a.lastCatalog = &doc
	a.catalogMu.Unlock()
}

// lastCatalogDocument returns a copy of the last catalog document read, or nil
// when ListModels has never read one.
func (a *api) lastCatalogDocument() *modelcatalog.Document {
	a.catalogMu.RLock()
	defer a.catalogMu.RUnlock()
	if a.lastCatalog == nil {
		return nil
	}
	doc := *a.lastCatalog
	doc.Models = append([]modelcatalog.Model(nil), doc.Models...)
	return &doc
}

// authorizeListModels authenticates an app-protocol ListModels call. With a
// client certificate it identifies the issuer by the certificate's SHA-256
// against the registry's pins and runs appClientCertOK. Without a certificate
// it allows only a loopback peer whose registry has at least one issuer without
// a pin (the development case); a non-loopback peer without a certificate is
// always refused.
func (a *api) authorizeListModels(ctx context.Context, peerAddr string) error {
	if a.app == nil {
		return unauthenticated("App is not configured")
	}
	state, _ := ctx.Value(peerTLSKey{}).(*tls.ConnectionState)
	if state != nil && len(state.PeerCertificates) > 0 {
		sum := sha256.Sum256(state.PeerCertificates[0].Raw)
		issuer, err := a.app.IssuerByClientCert(ctx, hex.EncodeToString(sum[:]))
		if err != nil {
			if errors.Is(err, appauth.ErrUnavailable) {
				return connect.NewError(connect.CodeUnavailable, errors.New("the issuer registry is unavailable"))
			}
			return unauthenticated("App's client certificate was refused")
		}
		return appClientCertOK(ctx, issuer)
	}
	if !loopbackPeer(peerAddr) {
		return unauthenticated("App's client certificate is required")
	}
	unpinned, err := a.app.HasUnpinnedIssuer(ctx)
	if err != nil {
		if errors.Is(err, appauth.ErrUnavailable) {
			return connect.NewError(connect.CodeUnavailable, errors.New("the issuer registry is unavailable"))
		}
		return unauthenticated("the issuer registry was refused")
	}
	if !unpinned {
		return unauthenticated("App's client certificate is required")
	}
	return nil
}

// loopbackPeer reports whether addr is a loopback IP:port (or a bare loopback
// IP).
func loopbackPeer(addr string) bool {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// staleModelList is the fail-closed answer: every model is unavailable and
// catalog_stale is set. When doc is non-nil it uses the last catalog document's
// names, classes and default; only a nil doc falls back to apigw's own
// configuration.
func (a *api) staleModelList(doc *modelcatalog.Document) *threadsv1.ListModelsResponse {
	if doc != nil {
		models := make([]*threadsv1.ModelInfo, 0, len(doc.Models))
		for _, m := range doc.Models {
			class, ok := modelClassProto(m.Class)
			if !ok {
				continue
			}
			models = append(models, &threadsv1.ModelInfo{
				Name:  m.Name,
				Class: class,
			})
		}
		defaultModel := doc.DefaultModel
		if defaultModel == "" {
			defaultModel = a.defaultModel
		}
		return &threadsv1.ListModelsResponse{
			Models:       models,
			DefaultModel: defaultModel,
			CatalogStale: true,
		}
	}
	models := make([]*threadsv1.ModelInfo, 0, len(a.models))
	for _, name := range a.models {
		class, ok := modelClassProto(a.modelClasses[name])
		if !ok {
			continue
		}
		models = append(models, &threadsv1.ModelInfo{
			Name:  name,
			Class: class,
		})
	}
	return &threadsv1.ListModelsResponse{
		Models:       models,
		DefaultModel: a.defaultModel,
		CatalogStale: true,
	}
}

// modelClassProto maps the configuration's model class onto the contract enum.
// The bool is false for an unclassified model, which callers omit so
// MODEL_CLASS_UNSPECIFIED never appears in a response.
func modelClassProto(class string) (threadsv1.ModelClass, bool) {
	switch class {
	case agent.ModelClassLocal:
		return threadsv1.ModelClass_MODEL_CLASS_LOCAL, true
	case agent.ModelClassPublic:
		return threadsv1.ModelClass_MODEL_CLASS_PUBLIC, true
	default:
		return threadsv1.ModelClass_MODEL_CLASS_UNSPECIFIED, false
	}
}

// cloneModelClasses copies a class map so the gateway never shares it with
// caller configuration.
func cloneModelClasses(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for model, class := range in {
		out[model] = class
	}
	return out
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
// newest verified App settings. A legacy thread has none and fails closed.
const settingsHandler = "Settings"

// appThreadIDPrefix marks the runtime's derived id for a App thread. A legacy
// run token must never name one: its Restate object is reachable only through
// the verified App message path.
const appThreadIDPrefix = "at_"

// legacyAppThreadRefusal is the one answer a legacy caller gets for a App
// thread id. It names no value from the token.
const legacyAppThreadRefusal = "the thread id is not available to this caller"

// isAppThreadID reports whether id is one of the runtime's derived App thread
// ids.
func isAppThreadID(id string) bool {
	return strings.HasPrefix(id, appThreadIDPrefix)
}

// appThreadRefused refuses a legacy path that names a App thread.
func appThreadRefused() error {
	return connect.NewError(connect.CodePermissionDenied, errors.New(legacyAppThreadRefusal))
}

// appThreadArtifactRefusal is GetArtifact's answer for a App thread: the fixed
// refusal, plus where an app thread's exports go instead. It names no value
// from the token or the request.
const appThreadArtifactRefusal = legacyAppThreadRefusal +
	": GetArtifact serves legacy threads only; an app thread's exports are delivered" +
	" only through the SendMessage output_grant, to the app's own storage, so fetch them there"

// appThreadArtifactRefused refuses GetArtifact for a App thread and points the
// caller at the output grant, the only egress for an app thread's exports.
func appThreadArtifactRefused() error {
	return connect.NewError(connect.CodePermissionDenied, errors.New(appThreadArtifactRefusal))
}

// appIssuer reads iss from an unverified compact JWS and returns it only when
// the gateway's registry already trusts that issuer. It exists to route
// SendMessage between the App and legacy authentication paths; nothing in the
// payload is trusted until VerifyMessage has checked the signature.
func appIssuer(reg *appauth.Registry, raw string) string {
	if reg == nil || raw == "" || len(raw) > appauth.MaxTokenBytes {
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

// appSendRequest is the part of a message request the App start-run path uses.
// The threads.v1 handler has no dev files; the legacy v1 handler still carries
// them until R3 Task 12 removes the app use of that path.
type appSendRequest struct {
	threadID        string
	messages        []*v1.Message
	inputFiles      []*v1.InputFile
	devFiles        []*v1.DevFile
	hasContinuation bool
	// continuation is the threads.v1 continuation (§9a); legacy marks the v1
	// SendMessage path, which refuses a continuation (README §2.4: the app
	// start-run call is threads.v1 only).
	continuation *threadsv1.Continuation
	legacy       bool
	outputGrant  *threadsv1.OutputGrant
}

// SendMessage verifies an app-message+jwt and starts one run on the thread it
// names (README §2.4). The request carries no dev files, model or sandbox
// timeout: the model comes from the signed thread settings.
func (a *appThreadService) SendMessage(
	ctx context.Context,
	req *connect.Request[threadsv1.SendMessageRequest],
) (*connect.Response[threadsv1.SendMessageResponse], error) {
	raw, ok := bearerToken(req.Header())
	if !ok {
		return nil, unauthenticated("the message token was refused")
	}
	runID, err := a.appSend(ctx, raw, appSendRequest{
		threadID:        req.Msg.GetThreadId(),
		messages:        req.Msg.GetMessages(),
		inputFiles:      req.Msg.GetInputFiles(),
		hasContinuation: req.Msg.GetContinuation() != nil,
		continuation:    req.Msg.GetContinuation(),
		outputGrant:     req.Msg.GetOutputGrant(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&threadsv1.SendMessageResponse{RunId: runID}), nil
}

// appSend verifies a App message token and starts one run on the thread it
// names. The check order follows README §2.4: token, thread, stored tenant,
// inputs, then the thread's ceiling. Every refusal is unauthenticated except a
// malformed request (invalid_argument) and a start label above the ceiling
// (failed_precondition).
func (a *api) appSend(ctx context.Context, raw string, req appSendRequest) (string, error) {
	if a.app == nil {
		return "", unauthenticated("App is not configured")
	}
	if a.sender == nil {
		return "", appUnavailable()
	}

	token, err := a.app.VerifyMessage(ctx, raw, time.Now(), a.replay)
	if err != nil {
		return "", appAuthError(err, "the message token was refused")
	}
	// The call token's jti is the run's mjti: one opaque id joins App's audit,
	// this run's events and its logs. It is not a bearer credential.
	ctx = telemetry.WithCorrelation(ctx, token.JTI)
	if req.threadID != token.Thread {
		return "", unauthenticated("the message token was refused")
	}
	if !natsx.ValidID(token.Tenant) {
		return "", unauthenticated("the message token was refused")
	}
	if !appauth.ValidThreadID(token.Thread) {
		return "", unauthenticated("the message token was refused")
	}
	issuer, err := a.app.Current(ctx, token.Iss)
	if err != nil {
		return "", appAuthError(err, "the message token was refused")
	}
	appName := issuer.AppName()
	hasContext := issuer.Has(appauth.CapContext)
	if req.hasContinuation && len(req.messages) != 0 {
		return "", invalidMessage("a continuation carries no new message")
	}
	if req.hasContinuation && len(req.inputFiles) != 0 {
		return "", invalidMessage("a continuation carries no input files")
	}
	if req.hasContinuation && len(req.devFiles) != 0 {
		return "", invalidMessage("a continuation carries no dev files")
	}
	if req.hasContinuation && (req.legacy || req.continuation == nil) {
		return "", connect.NewError(connect.CodeUnimplemented, errors.New("a continuation is accepted on the threads.v1 SendMessage only"))
	}
	if hasContext && len(req.messages) > 1 {
		return "", invalidMessage("a App message carries exactly one new user message")
	}
	if !req.hasContinuation {
		if err := validateMessages(req.messages); err != nil {
			return "", err
		}
	}

	tenantKey := tenancy.KeyFor(token.Iss, token.Tenant)
	internalID := appauth.InternalThreadID(token.Iss, token.Thread)
	if err := a.checkThreadEnded(ctx, tenancy.IssuerKeyFor(token.Iss), internalID); err != nil {
		return "", err
	}
	if a.js != nil {
		controls, err := appcontrols.Open(ctx, a.js)
		if err != nil {
			return "", connect.NewError(connect.CodeUnavailable, errors.New("the controls store is unavailable"))
		}
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		cancelled, readErr := controls.Cancelled(cctx, tenantKey, internalID, token.JTI, time.Now().UTC())
		cancel()
		if readErr != nil {
			return "", connect.NewError(connect.CodeUnavailable, errors.New("the controls store is unavailable"))
		}
		if cancelled {
			telemetry.Metrics().AppRefusals.Add(ctx, appName, telemetry.AppTyp("run"), telemetry.RefusalCancelled)
			return "", connect.NewError(connect.CodeFailedPrecondition, errors.New("the message's mjti was cancelled"))
		}
	}
	key := agent.ThreadKey(tenantKey, internalID)
	var stored appauth.Settings
	if err := a.sender.Call(ctx, threadService, key, settingsHandler, nil, &stored); err != nil {
		return "", unauthenticated("the thread was refused")
	}
	if stored.Tenant != token.Tenant {
		return "", unauthenticated("the thread was refused")
	}
	if stored.Thread != token.Thread || stored.Iss != token.Iss {
		return "", unauthenticated("the thread was refused")
	}
	var snapshot map[appauth.Capability]appauth.Endpoint
	if err := a.sender.Call(ctx, threadService, key, capabilitiesHandler, nil, &snapshot); err != nil {
		return "", unauthenticated("the thread was refused")
	}

	effective := stored
	if token.SettingsVersion > stored.Version {
		var raw string
		effective, raw, err = a.newerSettings(ctx, token, stored, snapshot)
		if err != nil {
			return "", err
		}
		storedNewer, err := a.storeNewerSettings(ctx, key, effective)
		if err != nil {
			return "", err
		}
		if storedNewer {
			if err := a.recordSettingsEnvelope(ctx, tenancy.KeyFor(effective.Iss, effective.Tenant), raw); err != nil {
				return "", err
			}
		}
	}

	entries, err := appInputEntries(req)
	if err != nil {
		return "", invalidArgument("input manifest")
	}
	if len(entries) == 0 {
		if token.Inputs != "" {
			return "", unauthenticated("the input manifest was refused")
		}
	} else {
		digest, err := appauth.InputsDigest(entries)
		if err != nil {
			return "", invalidArgument("input manifest")
		}
		if token.Inputs != digest {
			return "", unauthenticated("the input manifest was refused")
		}
	}

	// One digest check covers the request's messages for every app: the one new
	// message with context, the full history without it, the empty list for a
	// continuation (README §2.4).
	digest, err := appauth.MessagesDigest(appDigestMessages(req.messages))
	if err != nil {
		return "", invalidArgument("messages")
	}
	if token.Messages != digest {
		return "", unauthenticated("the messages digest was refused")
	}

	// The output grant is bound by the token's outputs claim: present together
	// or not at all, and the digest must match (README §2.4). It is only for
	// an app without the files capability; an app with files gets its upload
	// grants from GetOutputGrant and a request carrying one is refused, never
	// ignored (HIS-10).
	var outputGrant *outputgrant.Grant
	if req.outputGrant != nil {
		_, effectiveFiles := appauth.EffectiveCapabilities(snapshot, issuer)[appauth.CapFiles]
		if issuer.Has(appauth.CapFiles) || effectiveFiles {
			return "", invalidArgument("output grant")
		}
		digestGrant, err := digestOutputGrant(req.outputGrant)
		if err != nil {
			return "", invalidArgument("output grant")
		}
		outputs, err := appauth.OutputsDigest(digestGrant)
		if err != nil {
			return "", invalidArgument("output grant")
		}
		if token.Outputs != outputs {
			return "", unauthenticated("the output grant was refused")
		}
		outputGrant, err = a.checkOutputGrant(outputGrantFromDigest(digestGrant), token.Tenant)
		if err != nil {
			return "", err
		}
	} else if token.Outputs != "" {
		return "", unauthenticated("the output grant was refused")
	}
	if req.hasContinuation {
		return a.appContinue(ctx, continueRequest{
			token:       token,
			issuer:      issuer,
			snapshot:    snapshot,
			effective:   effective,
			tenantKey:   tenantKey,
			internalID:  internalID,
			threadKey:   key,
			outputGrant: outputGrant,
			cont:        req.continuation,
		})
	}

	if !hasContext {
		if err := appMessageLabels(req.messages, effective.Ceiling); err != nil {
			return "", err
		}
	}

	start := appauth.StartLabel(entries)
	if !hasContext {
		// Caller-sent history counts at the thread's ceiling: the ceiling is the
		// floor of the run's starting label (design §12.4, §12.8).
		start = start.Join(effective.Ceiling)
	}
	if !effective.Ceiling.Covers(start) {
		return "", connect.NewError(connect.CodeFailedPrecondition,
			errors.New("the message's inputs are above the thread's ceiling"))
	}
	// Caller-sent history counts at the thread's ceiling label (design §12.4):
	// the run label starts at the join of the inputs and the ceiling, never
	// lower. The ceiling covers the inputs, so the join is the ceiling.
	start = effective.Ceiling

	files, _, err := a.stageFiles(ctx, tenantKey, internalID, appName, req.devFiles, req.inputFiles)
	if err != nil {
		return "", err
	}

	// The mjti index is written before the run starts so an early cancel can
	// find the run (R2-2). A failed index write refuses the message and starts
	// no run (R3-1 b).
	runID, err := newAppRunID()
	if err != nil {
		return "", connect.NewError(connect.CodeInternal, errors.New("generate a run id"))
	}
	if a.js != nil {
		records, err := runrecord.Open(ctx, a.js)
		if err != nil {
			return "", connect.NewError(connect.CodeUnavailable, errors.New("record the message index"))
		}
		if err := records.PutMJTIIndex(ctx, tenantKey, internalID, token.JTI, runID); err != nil {
			return "", connect.NewError(connect.CodeUnavailable, errors.New("record the message index"))
		}
	}

	out := agent.SendOutput{}
	err = agent.CallThreadSend(ctx, a.sender, key, agent.SendInput{
		RunID:           runID,
		Messages:        toLLMMessages(req.messages),
		User:            token.Sub,
		Files:           files,
		Tenant:          token.Tenant,
		TenantKey:       tenantKey,
		Space:           effective.Space,
		AppName:         appName,
		LiteLLMKeyRef:   issuer.LiteLLMKeyRef,
		Label:           start.Level,
		MessageIAT:      token.IAT,
		MJTI:            token.JTI,
		Agent:           token.Agent,
		Grant:           token.Grant,
		StartLabel:      start,
		StartedSettings: effective,
		OutputGrant:     outputGrant,
		TraceContext:    telemetry.TraceContext(ctx),
	}, &out)
	if err != nil {
		return "", senderError(err)
	}
	if !natsx.ValidID(out.RunID) {
		return "", connect.NewError(connect.CodeInternal, errors.New("thread returned an invalid run id"))
	}
	return out.RunID, nil
}

// newAppRunID returns a fresh run id for the Thread to use, so the gateway can
// write the mjti index before the run starts.
func newAppRunID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// newerSettings fetches the settings a message token names when they are newer
// than the stored copy. App must answer a version at least as new, for the same
// thread and identity, or the message is refused (README §2.8).
func (a *api) newerSettings(ctx context.Context, token appauth.MessageToken, stored appauth.Settings, snapshot map[appauth.Capability]appauth.Endpoint) (appauth.Settings, string, error) {
	refused := unauthenticated("the newer settings were refused")
	if a.app == nil || a.appSigner == nil || a.appDeployment == "" {
		return appauth.Settings{}, "", refused
	}
	// GetThreadSettings is a runtime-to-app call owned by the context capability.
	// The entry's generation is read authoritatively before using it.
	issuer, err := a.app.Current(ctx, token.Iss)
	if err != nil {
		if errors.Is(err, appauth.ErrUnavailable) {
			return appauth.Settings{}, "", connect.NewError(connect.CodeUnavailable, errors.New("the issuer registry is unavailable"))
		}
		return appauth.Settings{}, "", refused
	}
	// With context off — in the thread's snapshot and the current entry — the
	// runtime must not call out; the app's earlier push is the only settings
	// source (design §12.2).
	endpoint, status := appauth.EffectiveCapability(snapshot, issuer, appauth.CapContext)
	if status != appauth.CapabilityActive {
		return appauth.Settings{}, "", refused
	}
	callToken, err := appauth.MintCall(a.appSigner, a.appDeployment, appauth.RunBinding{
		App:    tenancy.IssuerKeyFor(token.Iss).String(),
		Sub:    token.Sub,
		Tenant: token.Tenant,
		Thread: token.Thread,
		Space:  stored.Space,
		MJTI:   token.JTI,
		Agent:  token.Agent,
		Grant:  token.Grant,
	}, endpoint.Audience, "threads.settings", appauth.Act{Kind: "runtime", Name: "agent-runtime"}, time.Now())
	if err != nil {
		return appauth.Settings{}, "", refused
	}
	client, err := appclient.New(endpoint.URL, nil)
	if err != nil {
		return appauth.Settings{}, "", refused
	}
	raw, err := client.GetThreadSettings(ctx, callToken, token.Thread)
	if err != nil {
		return appauth.Settings{}, "", refused
	}
	settings, err := a.app.VerifySettings(ctx, raw, time.Now())
	if err != nil {
		return appauth.Settings{}, "", refused
	}
	if a.appDeployment != "" && settings.Aud != a.appDeployment {
		return appauth.Settings{}, "", refused
	}
	if settings.Iss != token.Iss ||
		settings.Thread != token.Thread ||
		settings.Tenant != stored.Tenant ||
		settings.Owner != stored.Owner {
		return appauth.Settings{}, "", refused
	}
	if settings.Version < token.SettingsVersion {
		return appauth.Settings{}, "", refused
	}
	return settings, raw, nil
}

// storeNewerSettings makes the settings fetched from App the thread's newest
// verified copy (README §2.8). The run reads the thread's settings at every
// step and takes the stricter of those and the ones it started with; without
// this, a run started under the fetched version would still be held to the
// stale stored one, so a loosening would not apply to the next run. A 409
// means the outbox already delivered this or a newer version, which is fine:
// the run then takes the stricter of the two.
func (a *api) storeNewerSettings(ctx context.Context, key string, settings appauth.Settings) (bool, error) {
	var result agent.PutResult
	err := agent.CallPutSettings(ctx, a.sender, key, settings, &result)
	if err == nil {
		return true, nil
	}
	var httpErr *restatex.HTTPError
	if errors.As(err, &httpErr) && httpErr.Status == http.StatusConflict {
		return false, nil
	}
	return false, connect.NewError(connect.CodeUnavailable, errors.New("the newer settings could not be stored"))
}

// appDigestMessages maps request messages onto the messages digest's input
// shape. Every field is included, including empty values and labels as sent.
func appDigestMessages(messages []*v1.Message) []appauth.DigestMessage {
	out := make([]appauth.DigestMessage, 0, len(messages))
	for _, m := range messages {
		d := appauth.DigestMessage{
			ID:         m.GetId(),
			Role:       m.GetRole(),
			Content:    m.GetContent(),
			ToolCallID: m.GetToolCallId(),
			Label:      m.GetLabel(),
		}
		d.ToolCalls = make([]appauth.DigestToolCall, 0, len(m.GetToolCalls()))
		for _, call := range m.GetToolCalls() {
			d.ToolCalls = append(d.ToolCalls, appauth.DigestToolCall{
				ID:            call.GetId(),
				Name:          call.GetName(),
				ArgumentsJSON: call.GetArgumentsJson(),
			})
		}
		out = append(out, d)
	}
	return out
}

// digestOutputGrant maps a threads.v1 OutputGrant onto the canonical outputs
// digest input: ordered form fields, whole-second expiry, every member present.
func digestOutputGrant(raw *threadsv1.OutputGrant) (appauth.DigestOutputGrant, error) {
	if raw.GetExpires() == nil {
		return appauth.DigestOutputGrant{}, errors.New("output grant expires is required")
	}
	expires := raw.GetExpires().AsTime()
	if expires.Nanosecond() != 0 {
		return appauth.DigestOutputGrant{}, errors.New("output grant expires must be whole seconds")
	}
	fields := make([]appauth.DigestFormField, 0, len(raw.GetFields()))
	seen := make(map[string]struct{}, len(raw.GetFields()))
	for _, f := range raw.GetFields() {
		if _, dup := seen[f.GetName()]; dup {
			return appauth.DigestOutputGrant{}, errors.New("output grant repeats a form field")
		}
		seen[f.GetName()] = struct{}{}
		fields = append(fields, appauth.DigestFormField{Name: f.GetName(), Value: f.GetValue()})
	}
	return appauth.DigestOutputGrant{
		URL:         raw.GetUrl(),
		Fields:      fields,
		MaxBytes:    raw.GetMaxBytes(),
		ExpiresUnix: expires.Unix(),
		Recipient:   raw.GetRecipient(),
	}, nil
}

// outputGrantFromDigest converts the canonical grant into the run input's
// grant. The uploader checks it before the run starts.
func outputGrantFromDigest(g appauth.DigestOutputGrant) *outputgrant.Grant {
	fields := make(map[string]string, len(g.Fields))
	for _, f := range g.Fields {
		fields[f.Name] = f.Value
	}
	return &outputgrant.Grant{
		URL:       g.URL,
		Fields:    fields,
		MaxBytes:  g.MaxBytes,
		Expires:   time.Unix(g.ExpiresUnix, 0).UTC(),
		Recipient: g.Recipient,
	}
}

// appMessageLabels refuses an unknown message label as invalid_argument and a
// label above the thread's ceiling as failed_precondition label_above_ceiling.
func appMessageLabels(messages []*v1.Message, ceiling labels.Label) error {
	for _, m := range messages {
		level := m.GetLabel()
		if level == "" {
			continue
		}
		if _, err := labels.Parse(level, nil); err != nil {
			return invalidArgument("message label")
		}
		if !ceiling.Covers(labels.Label{Level: level}) {
			return connect.NewError(connect.CodeFailedPrecondition,
				errors.New("label_above_ceiling: the message's label is above the thread's ceiling"))
		}
	}
	return nil
}

// appInputEntries is the canonical input manifest the message token commits
// to (README §11.1). An input file must carry its sha256; a dev file's is
// computed from its content.
func appInputEntries(req appSendRequest) ([]appauth.InputEntry, error) {
	entries := make([]appauth.InputEntry, 0, len(req.inputFiles)+len(req.devFiles))
	for _, f := range req.inputFiles {
		label, err := labels.Parse(f.GetLevel(), f.GetCompartments())
		if err != nil {
			return nil, err
		}
		entries = append(entries, appauth.InputEntry{
			Set:    "input",
			Name:   f.GetName(),
			SHA256: f.GetSha256(),
			Label:  label,
		})
	}
	for _, f := range req.devFiles {
		label, err := labels.Parse(f.GetLevel(), f.GetCompartments())
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(f.GetContent())
		entries = append(entries, appauth.InputEntry{
			Set:    "dev",
			Name:   f.GetName(),
			SHA256: hex.EncodeToString(sum[:]),
			Label:  label,
		})
	}
	return entries, nil
}

// verifyAppSettings checks one compact settings document and its caller. Every
// refusal is Unauthenticated and names no check: which one failed is not the
// caller's to learn. It returns the live issuer entry it read, so the caller
// takes the capability snapshot from the same lookup.
func (a *api) verifyAppSettings(ctx context.Context, raw string) (appauth.Settings, appauth.Issuer, error) {
	if a.app == nil {
		return appauth.Settings{}, appauth.Issuer{}, unauthenticated("App is not configured")
	}
	settings, err := a.app.VerifySettings(ctx, raw, time.Now())
	if err != nil {
		return appauth.Settings{}, appauth.Issuer{}, appAuthError(err, "the settings document was refused")
	}
	if a.appDeployment != "" && settings.Aud != a.appDeployment {
		return appauth.Settings{}, appauth.Issuer{}, unauthenticated("the settings document was refused")
	}
	issuer, err := a.app.Current(ctx, settings.Iss)
	if err != nil {
		if errors.Is(err, appauth.ErrUnavailable) {
			return appauth.Settings{}, appauth.Issuer{}, connect.NewError(connect.CodeUnavailable, errors.New("the issuer registry is unavailable"))
		}
		return appauth.Settings{}, appauth.Issuer{}, unauthenticated("the settings document was refused")
	}
	if err := appClientCertOK(ctx, issuer); err != nil {
		return appauth.Settings{}, appauth.Issuer{}, err
	}
	return settings, issuer, nil
}

// appClientCertOK enforces the issuer's client-certificate pin, if it has one.
// The certificate is defence in depth: the signature remains the authority.
func appClientCertOK(ctx context.Context, issuer appauth.Issuer) error {
	pin := strings.ToLower(strings.ReplaceAll(issuer.ClientCertSHA256, ":", ""))
	if pin == "" {
		return nil
	}
	state, _ := ctx.Value(peerTLSKey{}).(*tls.ConnectionState)
	if state == nil || len(state.PeerCertificates) == 0 {
		return unauthenticated("App's client certificate is required")
	}
	sum := sha256.Sum256(state.PeerCertificates[0].Raw)
	got := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(got), []byte(pin)) != 1 {
		return unauthenticated("App's client certificate was refused")
	}
	return nil
}

// appIngressError maps a Thread call failure onto a Connect code without
// forwarding the ingress body. conflict is the code for a 409: already_exists
// at CreateThread, failed_precondition at UpdateThreadSettings. A 404 is a
// handler's own answer (ThreadIndex/Owner: the thread id is not known) and is
// InvalidArgument; a call through ThreadGate uses appGateError instead.
func appIngressError(err error, conflict connect.Code, reason string) error {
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

// appGateError maps a failed ThreadGate call (Claim, CreateThread,
// PutSettings) like appIngressError, except that a 404 is Unavailable: neither
// the gate nor the handlers it forwards to answers 404, so it means ThreadGate
// is not registered (a gateway newer than the runtime, e.g. a rollback done in
// the wrong order), and the caller should retry rather than fix its settings.
func appGateError(err error, conflict connect.Code, reason string) error {
	var httpErr *restatex.HTTPError
	if errors.As(err, &httpErr) && httpErr.Status == http.StatusNotFound {
		return connect.NewError(connect.CodeUnavailable, errors.New("the thread service is unavailable"))
	}
	return appIngressError(err, conflict, reason)
}

// appAuthError maps an appauth refusal onto a Connect error. When the issuer
// registry cannot be reached the code is unavailable, as the contract requires;
// every other refusal keeps the fixed unauthenticated answer.
func appAuthError(err error, refused string) error {
	if errors.Is(err, appauth.ErrUnavailable) {
		return connect.NewError(connect.CodeUnavailable, errors.New("the issuer registry is unavailable"))
	}
	return unauthenticated(refused)
}

// appUnavailable refuses when the gateway cannot reach the thread services.
func appUnavailable() error {
	return connect.NewError(connect.CodeUnavailable, errors.New("the thread service is not configured"))
}

// holdUnavailable refuses a settings document that asks for a positive approval
// hold on an app lacking the signals or landing capability (design §12.1).
func holdUnavailable() error {
	return connect.NewError(connect.CodeFailedPrecondition,
		errors.New("hold_unavailable: approval holding needs the signals and landing capabilities"))
}

// threadEndedError is the fixed failed_precondition refusal for an ended thread.
func threadEndedError() error {
	return connect.NewError(connect.CodeFailedPrecondition,
		errors.New("thread_ended: the thread has ended"))
}

// checkThreadEnded reads the permanent end_thread tombstone authoritatively. A
// read error fails closed with Unavailable; an ended thread is refused with
// failed_precondition thread_ended (§12.6).
func (a *api) checkThreadEnded(ctx context.Context, issuerKey tenancy.IssuerKey, at string) error {
	if a.js == nil {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	store, err := appcontrols.Open(cctx, a.js)
	if err != nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("the controls store is unavailable"))
	}
	ended, err := store.Ended(cctx, issuerKey, at)
	if err != nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("the controls store is unavailable"))
	}
	if ended {
		return threadEndedError()
	}
	return nil
}

// recordSettingsEnvelope appends an applied signed settings document to the
// command journal. A nil journal skips journaling for callers that do not use
// the restore default.
func (a *api) recordSettingsEnvelope(ctx context.Context, tenant tenancy.Key, raw string) error {
	if a.journal == nil {
		return nil
	}
	if err := a.journal.Append(ctx, tenant, raw, ""); err != nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("the settings could not be recorded in the command journal"))
	}
	return nil
}

// continueRequest is what appSend has verified when a request carries a
// continuation: the message token, the issuer, the thread's capability
// snapshot and effective settings, and the bound output grant.
type continueRequest struct {
	token       appauth.MessageToken
	issuer      appauth.Issuer
	snapshot    map[appauth.Capability]appauth.Endpoint
	effective   appauth.Settings
	tenantKey   tenancy.Key
	internalID  string
	threadKey   string
	outputGrant *outputgrant.Grant
	cont        *threadsv1.Continuation
}

// continuationTransitionTimeout bounds the gateway's RunSignals/Transition call
// (W-1: no caller waits behind a delivery attempt).
const continuationTransitionTimeout = 10 * time.Second

// continuationRefused is the §9a refusal for err, whose message starts with
// the contract's code.
func continuationRefused(err error) error {
	return connect.NewError(connect.CodeFailedPrecondition, err)
}

// appContinue continues a held run (README §9a; plan R2-4), synchronously,
// before SendMessage answers. appSend has already verified the message token,
// refused an ended thread and a cancelled mjti, and checked the digests. In
// order: the app can hold (signals and landing) → the approval command and its
// bindings → Peek (continuation_expired) → action hash (approval_mismatch) →
// label against the ceiling (label_above_ceiling) → ResumeChecker
// (tool_not_allowed) → last, held -> decided through RunSignals/Transition with
// author continuation:<continuation run id>. Only then does the new run start;
// it claims the held state with that run id.
func (a *api) appContinue(ctx context.Context, r continueRequest) (string, error) {
	expired := continuationRefused(agent.ErrContinuationExpired)
	unavailable := func(what string) error {
		return connect.NewError(connect.CodeUnavailable, errors.New(what))
	}
	// An app without signals and landing can never hold a run (design §9a,
	// §12.1), and a removal expires every held approval: nothing to continue.
	// A suspension (endpoint or audience change) keeps held runs held.
	for _, c := range []appauth.Capability{appauth.CapSignals, appauth.CapLanding} {
		if _, status := appauth.EffectiveCapability(r.snapshot, r.issuer, c); status != appauth.CapabilityActive && status != appauth.CapabilitySuspended {
			return "", expired
		}
	}
	cmd, err := a.app.VerifyApproval(ctx, r.cont.GetAppApproval(), time.Now(), a.replay)
	if err != nil {
		return "", appAuthError(err, "the approval command was refused")
	}
	if err := requireIssuerCert(ctx, cmd.Iss, a.app); err != nil {
		return "", err
	}
	if r.cont.GetPrevRunId() != cmd.Run {
		return "", connect.NewError(connect.CodeInvalidArgument, errors.New("the continuation does not match the approval command"))
	}
	// The command's run binding must be the message token's thread, tenant and
	// issuer (finding 13); its run and mjti must name the held run.
	if cmd.Iss != r.token.Iss || cmd.Tenant != r.token.Tenant || cmd.Thread != r.token.Thread ||
		!natsx.ValidID(cmd.Run) || !natsx.ValidID(cmd.Approval) || !natsx.ValidID(cmd.MJTI) {
		return "", permissionDenied("the approval command was refused")
	}
	if a.js == nil || a.keys == nil {
		return "", unavailable("the held state store is not configured")
	}
	records, err := a.runRecordStore(ctx)
	if err != nil {
		return "", unavailable("read the run record")
	}
	prev, err := records.Get(ctx, r.tenantKey, cmd.Run)
	switch {
	case errors.Is(err, runrecord.ErrNotFound):
		return "", expired
	case err != nil:
		return "", unavailable("read the run record")
	}
	if prev.TenantKey != r.tenantKey || prev.IssuerKey != tenancy.IssuerKeyFor(cmd.Iss) || prev.AT != r.internalID {
		// Another tenant key's or thread's run looks exactly like an absent one.
		return "", expired
	}
	if prev.MJTI != cmd.MJTI {
		return "", permissionDenied("the approval command was refused")
	}
	if prev.State != runrecord.StateHeld {
		return "", expired
	}

	rk, err := runkeys.Open(ctx, a.js, a.keys, r.tenantKey)
	if err != nil {
		return "", unavailable("open the held state")
	}
	held, err := heldstate.Open(ctx, a.js, rk, r.tenantKey)
	if err != nil {
		return "", unavailable("open the held state")
	}
	st, err := held.Peek(ctx, r.internalID, cmd.Run, time.Now())
	switch {
	case errors.Is(err, heldstate.ErrExpired):
		return "", expired
	case err != nil:
		return "", unavailable("read the held state")
	}
	if st.PrevRunID != cmd.Run || st.MJTI != cmd.MJTI {
		return "", permissionDenied("the approval command was refused")
	}
	if st.ApprovalID != cmd.Approval || st.ActionHash != cmd.ActionHash {
		return "", continuationRefused(agent.ErrApprovalMismatch)
	}
	approvals, err := a.approvalStore(ctx)
	if err != nil {
		return "", unavailable("read the approval record")
	}
	approvalKey, err := approvalstate.Key(r.tenantKey, cmd.Run, cmd.Approval)
	if err != nil {
		return "", permissionDenied("the approval command was refused")
	}
	rec, err := approvals.Get(ctx, approvalKey)
	switch {
	case errors.Is(err, approvalstate.ErrNotFound):
		return "", expired
	case err != nil:
		return "", unavailable("read the approval record")
	}
	if rec.ActionHash != cmd.ActionHash {
		return "", continuationRefused(agent.ErrApprovalMismatch)
	}
	sameDecision := rec.State == approvalstate.StateDecided && rec.Decision == cmd.Decision && rec.Approver == cmd.Approver
	if rec.State != approvalstate.StateHeld && !sameDecision {
		return "", expired
	}
	if cmd.Decision == "approve" {
		// A destructive action needs the runtime's typed phrase (§9), read
		// from the held run's own approval.requested event.
		request, err := agent.HeldApproval(ctx, a.js, cmd.Run, cmd.Approval)
		switch {
		case errors.Is(err, agent.ErrApprovalNotPending):
			return "", expired
		case err != nil:
			return "", unavailable("read the held approval")
		}
		if err := request.CheckConfirmation(cmd.Confirmation); err != nil {
			return "", connect.NewError(connect.CodeInvalidArgument, agent.ErrConfirmationMismatch)
		}
	}
	if !r.effective.Ceiling.Covers(st.Label) {
		return "", continuationRefused(agent.ErrLabelAboveCeiling)
	}

	runID, err := newAppRunID()
	if err != nil {
		return "", connect.NewError(connect.CodeInternal, errors.New("generate a run id"))
	}
	controls, err := appcontrols.Open(ctx, a.js)
	if err != nil {
		return "", unavailable("the controls store is unavailable")
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	err = agent.AppResumeChecker{Controls: controls}.CheckResume(cctx, st, appcontrols.RunScope{
		TK:         r.tenantKey,
		AT:         r.internalID,
		Run:        runID,
		MJTI:       r.token.JTI,
		Space:      r.effective.Space,
		SpaceKnown: true,
		App:        r.issuer.AppName().String(),
	})
	cancel()
	switch {
	case errors.Is(err, agent.ErrToolNotAllowed):
		return "", continuationRefused(agent.ErrToolNotAllowed)
	case err != nil:
		return "", unavailable("the controls store is unavailable")
	}

	// Last: held -> decided, made by RunSignals (the single writer), with its
	// approval_resolved{decided} queued in the same handler (§9a.9, W-1).
	objKey, err := runsignals.ObjectKey(r.tenantKey, cmd.Run)
	if err != nil {
		return "", permissionDenied("the approval command was refused")
	}
	resolved, err := runsignals.ApprovalResolved(cmd.Run, cmd.Approval, runsignals.OutcomeDecided)
	if err != nil {
		return "", permissionDenied("the approval command was refused")
	}
	var result runsignals.TransitionResult
	tctx, tcancel := context.WithTimeout(ctx, continuationTransitionTimeout)
	err = runsignals.CallTransition(tctx, a.sender, objKey, runsignals.TransitionInput{
		ApprovalKey:  approvalKey,
		From:         approvalstate.StateHeld,
		To:           approvalstate.StateDecided,
		Author:       "continuation:" + runID,
		Decision:     cmd.Decision,
		Approver:     cmd.Approver,
		Confirmation: cmd.Confirmation,
		Signals:      []runsignals.Signal{resolved},
	}, &result)
	tcancel()
	if err != nil {
		return "", unavailable("record the approval decision")
	}
	if !result.Won {
		// A cancel or expiry won first: nothing runs. The one exception is a
		// retry of the same decision after a failed start (the held state was
		// not claimed, as Peek showed).
		cur := result.Current
		if cur.State != approvalstate.StateDecided || cur.Decision != cmd.Decision || cur.Approver != cmd.Approver {
			return "", expired
		}
	}

	if err := records.PutMJTIIndex(ctx, r.tenantKey, r.internalID, r.token.JTI, runID); err != nil {
		return "", unavailable("record the message index")
	}
	out := agent.SendOutput{}
	err = agent.CallThreadSend(ctx, a.sender, r.threadKey, agent.SendInput{
		RunID:           runID,
		User:            r.token.Sub,
		Tenant:          r.token.Tenant,
		TenantKey:       r.tenantKey,
		Space:           r.effective.Space,
		AppName:         r.issuer.AppName(),
		LiteLLMKeyRef:   r.issuer.LiteLLMKeyRef,
		Label:           st.Label.Level,
		MessageIAT:      r.token.IAT,
		MJTI:            r.token.JTI,
		Agent:           r.token.Agent,
		Grant:           r.token.Grant,
		StartLabel:      st.Label,
		StartedSettings: r.effective,
		OutputGrant:     r.outputGrant,
		TraceContext:    telemetry.TraceContext(ctx),
		Continuation: &agent.Continuation{
			PrevRunID:  cmd.Run,
			ApprovalID: cmd.Approval,
			ActionHash: cmd.ActionHash,
			Decision:   cmd.Decision,
			Approver:   cmd.Approver,
			CommandJTI: cmd.JTI,
		},
	}, &out)
	if err != nil {
		return "", senderError(err)
	}
	if !natsx.ValidID(out.RunID) {
		return "", connect.NewError(connect.CodeInternal, errors.New("thread returned an invalid run id"))
	}
	return out.RunID, nil
}
