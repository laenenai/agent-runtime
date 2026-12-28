// Package apigw is the public Connect API of the runtime: the calls that start
// a run, list the allowed models and cancel a run, and the stream that follows
// a run's events.
//
// It is a thin translation layer and deliberately holds no state. Every value a
// client sends that becomes a NATS subject, an object-store bucket or key, or a
// Restate key is validated here first — tenant, thread and run IDs through
// natsx.ValidID, and a dev file's name reduced to a single path segment — so
// the API is the one place a malformed identifier can enter the system. A model
// a message names is checked against the configured allowlist before any run is
// started; the runtime checks the same list again.
//
// Invariant: a caller only ever sees or stops its own tenant's runs. WatchRun
// checks the replayed events' tenant before sending anything, CancelRun checks
// it before calling the workflow, and both return NotFound for a run belonging
// to someone else — the same answer as for a run that does not exist.
package apigw

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"connectrpc.com/otelconnect"
	"filippo.io/age"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/laenenai/agent-runtime/internal/keyring"

	opsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/ops/v1/opsv1connect"
	threadsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1/v1connect"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	v1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/agex"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/cmdjournal"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/inputfetch"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/modelcatalog"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/outputgrant"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	sandboxproto "github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/toolauth"
)

// DefaultMaxDevFileBytes is the total size of dev files one SendMessage accepts
// when Config names none.
const DefaultMaxDevFileBytes int64 = 10 << 20

// DefaultWatchMaxStreamsPerIssuer is the default cap on concurrent WatchRun
// streams per issuer on one gateway node.
const DefaultWatchMaxStreamsPerIssuer = 500

// maxNameBytes caps one dev file's base name, so an upload key stays a sane
// length for the object store.
const maxNameBytes = 255

// Conversation limits. The gateway checks them before a run starts, so a
// conversation the model could never accept does not reach Restate.
const (
	maxMessages     = 500
	maxMessageBytes = 2 << 20
	// maxRequestOverheadBytes leaves room for envelopes and settings above the
	// conversation and inline-file content limits.
	maxRequestOverheadBytes int64 = 1 << 20
)

// Every Thread, ThreadIndex and Run handler is ingress-private: the gateway
// reaches them through the signed ThreadGate (agent.CallThreadSend,
// agent.CallThreadEnd, the reads) and RunGate (agent.CallRunCancel).
const (
	uploadsPrefix = "uploads/"

	// artifactChunkBytes is the read size of one GetArtifact chunk. It keeps
	// each stream message well below the transport's default limits while
	// moving a 100 MiB artifact in a few hundred chunks.
	artifactChunkBytes = 256 << 10
	// maxArtifactDownloadBytes is the platform's artifact-download limit.
	maxArtifactDownloadBytes = 100 << 20
)

// ThreadSender is the subset of restatex.Ingress the gateway calls. It is an
// interface so a test can answer without a Restate server. The gateway never
// resolves an awakeable: a decision is written on the approval record and
// ApprovalDelivery wakes the run, which acts only on the record.
type ThreadSender interface {
	Call(ctx context.Context, service, key, handler string, in, out any) error
}

// Config configures the gateway.
type Config struct {
	// DevAuth allows an http JWKS URL, which is how the local dev issuer
	// serves its key. It never disables verification: every call still needs a
	// valid run token.
	DevAuth bool
	// JWKSURL is the app's published key set and Issuer the iss its tokens
	// carry. Both are required for any call to be authenticated; when either
	// is missing the gateway refuses every request.
	JWKSURL string
	Issuer  string
	// Replay records every accepted token's jti so one token cannot be used
	// twice, also at another replica in front of the same store. Required.
	Replay authn.ReplayCache
	// MaxDevFileBytes caps the total dev-file content of one request; zero
	// means DefaultMaxDevFileBytes.
	MaxDevFileBytes int64
	// Models is the allowlist a message may name, in configuration order. It
	// is the same list the runtime enforces.
	Models []string
	// DefaultModel is the model a message that names none gets. Empty means
	// the first entry of Models.
	DefaultModel string
	// ModelClasses maps each model to "local" or "public". It is the fail-closed
	// fallback class for ListModels when the catalog is missing or stale.
	ModelClasses map[string]string
	// Keys is the tenant key manager this gateway uses to unwrap a thread's
	// workspace DEK when it stages an upload or streams an artifact. It is
	// required by every call that touches the workspace: without it the
	// gateway cannot read or write a sealed object, and it fails closed.
	Keys keyring.KeyManager
	// InputIdentity opens input files the app encrypted to the runtime's age
	// recipient. Nil accepts plaintext only.
	InputIdentity *age.X25519Identity
	// OutputGrants validates a SendMessageRequest's output grant. Nil refuses
	// every grant: without the policy the gateway cannot decide whether the
	// upload target and recipient are acceptable.
	OutputGrants *outputgrant.Uploader
	// Inputs fetches the presigned input URLs a message names. Nil refuses any
	// input_files request: without the policy the gateway cannot decide which
	// hosts are acceptable.
	Inputs *inputfetch.Fetcher
	// Docs serves the API reference: GET /docs (Scalar), /docs/scalar.js,
	// /docs/img/<name>.svg, /openapi.yaml and /openapi.json. They need no run
	// token; every RPC keeps its authentication. False registers none of them.
	Docs bool
	// App is the registry of issuers whose signed settings documents this
	// gateway accepts. Nil refuses every CreateThread and UpdateThreadSettings:
	// the signature, not a request header, is the authority.
	App *appauth.Registry
	// DeploymentID, when set, must equal the aud of every accepted settings
	// document. It is a second check on the registry's own deployment_id, so a
	// gateway and its issuer file cannot silently disagree.
	DeploymentID string
	// AppSigner mints the call token that fetch needs. Nil refuses a message
	// that needs newer settings.
	AppSigner *toolauth.Signer
	// Journal records every applied App-signed command for the restore default
	// (design §12.9). Nil disables journaling, for callers that do not exercise
	// the command journal.
	Journal *cmdjournal.Journal
	// Clock supplies the current time for WatchRun's watch-token check. Nil uses
	// time.Now; tests inject a fake clock to advance past exp while a stream is
	// open.
	Clock func() time.Time
	// WatchMaxStreamsPerIssuer caps concurrent WatchRun streams for one issuer
	// on this gateway node. Zero uses DefaultWatchMaxStreamsPerIssuer.
	WatchMaxStreamsPerIssuer int
	// Operators are the pinned operator identities that may flip the kill
	// switches through ops.v1.SwitchService (design D10). An empty list mounts
	// the service and refuses every call: no operator is configured, so the
	// switches keep their auth path and lose their callers.
	Operators []Operator
	// Production closes the operator auth's loopback no-certificate path: the
	// development rule (a loopback peer is the registry's one unpinned
	// operator) exists only on a non-production deployment, so dev artctl
	// needs zero setup while production always requires the pinned client
	// certificate.
	Production bool
}

// New builds the HTTP handler for both Connect services.
func New(cfg Config, js jetstream.JetStream, s ThreadSender) http.Handler {
	maxBytes := cfg.MaxDevFileBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxDevFileBytes
	}
	watchMaxStreams := cfg.WatchMaxStreamsPerIssuer
	if watchMaxStreams <= 0 {
		watchMaxStreams = DefaultWatchMaxStreamsPerIssuer
	}
	maxBodyBytes := requestBodyLimit(maxBytes)
	maxConnectReadBytes := maxBodyBytes
	if maxInt := int64(^uint(0) >> 1); maxConnectReadBytes > maxInt {
		maxConnectReadBytes = maxInt
	}
	api := &api{
		js:              js,
		keys:            cfg.Keys,
		sender:          s,
		maxDevFileBytes: maxBytes,
		models:          cfg.Models,
		defaultModel:    cfg.DefaultModel,
		modelClasses:    cloneModelClasses(cfg.ModelClasses),
		inputIdentity:   cfg.InputIdentity,
		outputGrants:    cfg.OutputGrants,
		inputs:          cfg.Inputs,
		app:             cfg.App,
		appDeployment:   cfg.DeploymentID,
		appSigner:       cfg.AppSigner,
		replay:          cfg.Replay,
		journal:         cfg.Journal,
		liteIssuer:      cfg.Issuer,
		clock:           cfg.Clock,
		watchMaxStreams: watchMaxStreams,
	}
	if api.defaultModel == "" && len(api.models) > 0 {
		api.defaultModel = api.models[0]
	}
	// The HTTP boundary limits the whole (possibly compressed) request;
	// WithReadMaxBytes applies the same compatible bound after decompression.
	// The telemetry interceptor is outermost so its server span covers the
	// authentication and handler work. Default options keep an inbound trace
	// context untrusted: it becomes a link, never a parent.
	otelOpts := []connect.HandlerOption{connect.WithReadMaxBytes(int(maxConnectReadBytes))}
	if ti, err := otelconnect.NewInterceptor(); err == nil {
		otelOpts = append(otelOpts, connect.WithInterceptors(ti))
	}
	opts := otelOpts
	opts = append(opts, connect.WithInterceptors(newAuthInterceptor(runTokenVerifier(cfg), cfg.App)))

	mux := http.NewServeMux()
	threadPath, threadHandler := v1connect.NewThreadServiceHandler(api, opts...)
	// Legacy SendMessage also accepts an app message token and shares its pin
	// check with the threads.v1 service.
	mux.Handle(threadPath, appPeerTLS(threadHandler))
	runPath, runHandler := v1connect.NewRunServiceHandler(api, opts...)
	mux.Handle(runPath, postOnlyStatus(appPeerTLS(runHandler)))
	// ControlService shares the run-token verifier: its roles come from the
	// token, never from a request header.
	controlPath, controlHandler := v1connect.NewControlServiceHandler(api, opts...)
	// ControlService carries app-signed control commands, which may pin the
	// issuer's client certificate; expose the peer chain like the App API.
	mux.Handle(controlPath, appPeerTLS(controlHandler))
	// ops.v1.SwitchService is the operator surface: the same kill switches
	// with their own authentication (design D10). No run-token interceptor
	// wraps it; operatorAuth identifies the caller from the pinned operator
	// registry — a presented client certificate, or a loopback peer on a
	// non-production deployment — and nothing in the request names scope.
	opsPath, opsHandler := opsv1connect.NewSwitchServiceHandler(&switchService{api}, otelOpts...)
	mux.Handle(opsPath, operatorAuth(cfg.Operators, cfg.Production, opsHandler))
	// ThreadService is App's API: its calls carry a App-signed document, not a
	// run token, so it deliberately has no run-token interceptor. The handler
	// verifies the document and, when the issuer pins one, the client
	// certificate.
	appPath, appHandler := threadsv1connect.NewThreadServiceHandler(&appThreadService{api}, otelOpts...)
	mux.Handle(appPath, appPeerTLS(appHandler))
	if cfg.Docs {
		registerDocs(mux)
	}
	return limitRequestBody(withInboundTraceContext(mux), maxBodyBytes)
}

// requestBodyLimit budgets protobuf JSON's worst-case string escaping plus
// padded base64 for inline files. It saturates rather than overflowing into a
// reject-all transport limit for an extreme operator-configured file cap.
func requestBodyLimit(maxDevFileBytes int64) int64 {
	// JSON escapes can use six bytes per input byte; base64 uses four bytes
	// per three input bytes.
	baseLimit := int64(maxMessageBytes)*6 + maxRequestOverheadBytes
	maxInt64 := int64(^uint64(0) >> 1)
	// Four is also the padding allowance for a partial base64 block. Check
	// before multiplying so a huge MaxDevFileBytes cannot wrap the result.
	if maxDevFileBytes/3 > (maxInt64-baseLimit-4)/4 {
		return maxInt64
	}
	limit := baseLimit + (maxDevFileBytes/3)*4
	if maxDevFileBytes%3 != 0 {
		limit += 4
	}
	return limit
}

// limitRequestBody caps a finite Connect request before authentication or
// payload decoding. WatchRun needs the same request cap; only its response is a
// long-lived stream, which is why the server has no whole-response write timeout.
func limitRequestBody(next http.Handler, maxBytes int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Body == nil {
			next.ServeHTTP(w, r)
			return
		}
		if r.ContentLength > maxBytes {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		next.ServeHTTP(w, r)
	})
}

// postOnlyStatus refuses anything but POST for GetRunStatus (§17: POST only).
// Connect would otherwise serve a side-effect-free method over GET too.
func postOnlyStatus(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == v1connect.RunServiceGetRunStatusProcedure && r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// withInboundTraceContext drops an inbound trace-context value the W3C format
// does not permit, or a tracestate over its bounds, before the telemetry
// interceptor reads it. A malformed value is never an error and never logged;
// each drop is counted under signal="context". tracestate never crosses the
// gateway in either direction.
func withInboundTraceContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var dropped int64
		if tp := r.Header.Get("traceparent"); tp != "" && !telemetry.ValidTraceparent(tp) {
			r.Header.Del("traceparent")
			dropped++
		}
		if ts := r.Header.Get("tracestate"); ts != "" {
			if !validTracestate(ts) {
				dropped++
			}
			r.Header.Del("tracestate")
		}
		if dropped > 0 {
			telemetry.RecordContextDrop(r.Context(), dropped)
		}
		next.ServeHTTP(w, r)
	})
}

// validTracestate accepts at most 512 bytes and 32 non-empty members.
func validTracestate(v string) bool {
	if len(v) > 512 {
		return false
	}
	members := strings.Split(v, ",")
	if len(members) > 32 {
		return false
	}
	for _, member := range members {
		if strings.TrimSpace(member) == "" {
			return false
		}
	}
	return true
}

// api serves both Connect services.
type api struct {
	js              jetstream.JetStream
	keys            keyring.KeyManager
	sender          ThreadSender
	maxDevFileBytes int64
	models          []string
	defaultModel    string
	modelClasses    map[string]string
	// catalogMu guards lastCatalog, the last catalog document ListModels read.
	catalogMu     sync.RWMutex
	lastCatalog   *modelcatalog.Document
	inputIdentity *age.X25519Identity
	outputGrants  *outputgrant.Uploader
	inputs        *inputfetch.Fetcher
	app           *appauth.Registry
	appDeployment string
	appSigner     *toolauth.Signer
	replay        authn.ReplayCache
	journal       *cmdjournal.Journal
	// liteIssuer is the iss the run-token verifier accepts (the dev/lite app).
	// It is a known issuer for an operator tenant target even though it has no
	// App registry entry.
	liteIssuer string
	// clock supplies the current time for watch-token verification; nil means
	// time.Now.
	clock func() time.Time
	// watchMu guards watchStreams, the per-issuer count of concurrent WatchRun
	// streams on this node.
	watchMu         sync.Mutex
	watchStreams    map[string]int
	watchMaxStreams int
}

// now returns the gateway's current time, using the injected clock when set.
func (a *api) now() time.Time {
	if a.clock != nil {
		return a.clock()
	}
	return time.Now()
}

// reserveWatchStream takes one slot in the issuer's concurrent-stream cap. It
// reports false when the cap is already reached.
func (a *api) reserveWatchStream(iss string) bool {
	a.watchMu.Lock()
	defer a.watchMu.Unlock()
	if a.watchStreams == nil {
		a.watchStreams = make(map[string]int)
	}
	if a.watchStreams[iss] >= a.watchMaxStreams {
		return false
	}
	a.watchStreams[iss]++
	return true
}

// releaseWatchStream returns one slot to the issuer's cap.
func (a *api) releaseWatchStream(iss string) {
	a.watchMu.Lock()
	defer a.watchMu.Unlock()
	if a.watchStreams[iss] <= 1 {
		delete(a.watchStreams, iss)
		return
	}
	a.watchStreams[iss]--
}

// runTokenVerifier builds the verifier for cfg's app, or nil when the gateway
// is not configured to verify anything. A nil verifier refuses every call, so a
// missing setting fails closed rather than open. A plaintext JWKS URL is
// accepted only with DevAuth, which is what the local dev issuer serves.
func runTokenVerifier(cfg Config) *authn.Verifier {
	if cfg.JWKSURL == "" || cfg.Issuer == "" || cfg.Replay == nil {
		return nil
	}
	u, err := url.Parse(cfg.JWKSURL)
	if err != nil || u.Host == "" {
		return nil
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !cfg.DevAuth {
			return nil
		}
	default:
		return nil
	}
	return authn.NewVerifier(cfg.JWKSURL, cfg.Issuer, authn.Audience, cfg.Replay)
}

// outputGrant converts and validates the request's presigned POST policy. A
// nil grant means the run keeps exports in temporary storage. Every refusal is
// InvalidArgument with a message safe to show: the grant itself is never
// quoted back.
func (a *api) outputGrant(raw *v1.OutputGrant, tenant string) (*outputgrant.Grant, error) {
	if raw == nil {
		return nil, nil
	}
	fields := make(map[string]string, len(raw.GetFields()))
	for name, value := range raw.GetFields() {
		fields[name] = value
	}
	grant := &outputgrant.Grant{
		URL:       raw.GetUrl(),
		Fields:    fields,
		MaxBytes:  raw.GetMaxBytes(),
		Expires:   raw.GetExpires().AsTime(),
		Recipient: raw.GetRecipient(),
	}
	return a.checkOutputGrant(grant, tenant)
}

// checkOutputGrant validates one converted grant before a run starts.
func (a *api) checkOutputGrant(grant *outputgrant.Grant, tenant string) (*outputgrant.Grant, error) {
	if grant == nil {
		return nil, nil
	}
	if a.outputGrants == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("output grants are not enabled"))
	}
	if err := a.outputGrants.Check(*grant, tenant); err != nil {
		switch {
		case errors.Is(err, outputgrant.ErrRecipientRequired),
			errors.Is(err, outputgrant.ErrExpired),
			errors.Is(err, outputgrant.ErrHostNotAllowed),
			errors.Is(err, outputgrant.ErrInvalid):
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		default:
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("output grant is not valid"))
		}
	}
	return grant, nil
}

// SendMessage stages the request's dev files, then asks the tenant's Thread
// object to start a run.
//
// The thread, tenant, user, space, roles and skills all come from the verified
// run token. A request that names a different thread is refused: a token is
// minted for one thread, and a caller must not be able to spend it on another.
func (a *api) SendMessage(
	ctx context.Context,
	req *connect.Request[v1.SendMessageRequest],
) (*connect.Response[v1.SendMessageResponse], error) {
	// A bearer whose iss is a configured App issuer is a message token; the
	// interceptor deliberately let it through without a run token. Anything
	// else keeps the legacy run-token path until R2.
	if raw, ok := bearerToken(req.Header()); ok && a.app != nil && appIssuer(a.app, raw) != "" {
		runID, err := a.appSend(ctx, raw, appSendRequest{
			threadID:        req.Msg.GetThreadId(),
			messages:        req.Msg.GetMessages(),
			inputFiles:      req.Msg.GetInputFiles(),
			devFiles:        req.Msg.GetDevFiles(),
			hasContinuation: req.Msg.GetContinuation() != nil,
			legacy:          true,
		})
		if err != nil {
			return nil, err
		}
		return connect.NewResponse(&v1.SendMessageResponse{RunId: runID}), nil
	}
	c, err := callerFrom(ctx)
	if err != nil {
		return nil, err
	}
	if isAppThreadID(c.claims.Thread) || isAppThreadID(req.Msg.GetThreadId()) {
		return nil, appThreadRefused()
	}
	if req.Msg.GetContinuation() != nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("approval continuation is not implemented"))
	}
	threadID := c.claims.Thread
	if requested := req.Msg.GetThreadId(); requested != "" && requested != threadID {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the run token names a different thread"))
	}
	if !natsx.ValidID(c.tenant) {
		return nil, invalidArgument("tenant")
	}
	if !natsx.ValidID(c.user) {
		return nil, invalidArgument("user")
	}
	if !natsx.ValidID(threadID) {
		return nil, invalidArgument("thread id")
	}
	if err := validateMessages(req.Msg.GetMessages()); err != nil {
		return nil, err
	}
	model := req.Msg.GetModel()
	if model != "" && !a.allowsModel(model) {
		return nil, connect.NewError(
			connect.CodeInvalidArgument,
			fmt.Errorf("model %q is not allowed; allowed models: %s", model, a.modelList()),
		)
	}
	idleSec := req.Msg.GetSandboxIdleTimeoutSec()
	if idleSec < 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("sandbox idle timeout must not be negative"))
	}
	grant, err := a.outputGrant(req.Msg.GetOutputGrant(), c.tenant)
	if err != nil {
		return nil, err
	}

	// The legacy run-token path has no issuer entry: its runs carry the
	// reserved label legacy, use the deployment LiteLLM key and compute their
	// tenancy tag with app legacy. TODO(R3 Task 12): remove with this path.
	files, storedInputs, err := a.stageFiles(ctx, c.tenantKey, threadID, telemetry.LegacyAppName(), req.Msg.GetDevFiles(), req.Msg.GetInputFiles())
	if err != nil {
		return nil, err
	}

	out := agent.SendOutput{}
	err = agent.CallThreadSend(
		ctx,
		a.sender,
		agent.ThreadKey(c.tenantKey, threadID),
		agent.SendInput{
			Messages:    toLLMMessages(req.Msg.GetMessages()),
			User:        c.user,
			Model:       model,
			Files:       files,
			IdleTimeout: time.Duration(idleSec) * time.Second,
			Tenant:      c.tenant,
			TenantKey:   c.tenantKey,
			Space:       c.claims.Space,
			AppName:     telemetry.LegacyAppName(),
			Roles:       c.claims.Roles,
			Label:       c.claims.Label,
			Skills:      c.claims.Skills,
			OutputGrant: grant,
			// The gateway's RPC span becomes the run's parent: Restate does not
			// carry the trace across its hops on its own in every deployment.
			TraceContext: telemetry.TraceContext(ctx),
		},
		&out,
	)
	if err != nil {
		return nil, senderError(err)
	}
	if !natsx.ValidID(out.RunID) {
		return nil, connect.NewError(connect.CodeInternal, errors.New("thread returned an invalid run id"))
	}
	a.publishInputAudit(ctx, c.tenantKey, threadID, out.RunID, storedInputs)
	return connect.NewResponse(&v1.SendMessageResponse{RunId: out.RunID}), nil
}

// publishInputAudit builds and publishes one content-free intake record. The
// run has already started, so publication failure is logged and never returned:
// retrying the request could not repair the record without starting another run.
func (a *api) publishInputAudit(ctx context.Context, tenantKey tenancy.Key, threadID, runID string, storedInputs []inputfetch.Stored) {
	if len(storedInputs) == 0 || a.js == nil {
		return
	}
	rec := audit.InputRecord{
		Schema:    audit.InputSchema,
		TenantKey: tenantKey,
		Thread:    threadID,
		Run:       runID,
		Files:     make([]audit.InputFileRecord, 0, len(storedInputs)),
	}
	for _, stored := range storedInputs {
		rec.Files = append(rec.Files, audit.InputFileRecord{
			Name:   stored.Name,
			Size:   stored.Size,
			SHA256: stored.SHA256,
		})
	}
	if err := audit.PublishInput(ctx, a.js, rec); err != nil {
		// Log only the record's identifiers and error, never an input URL.
		attrs := []any{"run", runID, "error", err}
		if isAppThreadID(threadID) {
			attrs = append(attrs, "at", threadID)
		}
		slog.Warn("apigw: publish the input audit record", attrs...)
	}
}

// ListModels returns the model allowlist and the model a message that names
// none gets. It is deliberately not tenant-scoped: it describes the deployment.
func (a *api) ListModels(
	ctx context.Context,
	_ *connect.Request[v1.ListModelsRequest],
) (*connect.Response[v1.ListModelsResponse], error) {
	if _, err := callerFrom(ctx); err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.ListModelsResponse{
		Models:       append([]string(nil), a.models...),
		DefaultModel: a.defaultModel,
	}), nil
}

// CancelRun asks a run's workflow to stop. The run's owner is read from its
// events, the same rule WatchRun applies, so another tenant's run is NotFound
// and its workflow is never called. Run/Cancel stops a running run through
// its cancel promise and ends a held run itself, with the reason the run
// would take (stopped_by_operator unless an app record or switch says
// otherwise); a held run a continuation won answers FailedPrecondition.
func (a *api) CancelRun(
	ctx context.Context,
	req *connect.Request[v1.CancelRunRequest],
) (*connect.Response[v1.CancelRunResponse], error) {
	c, err := callerFrom(ctx)
	if err != nil {
		return nil, err
	}
	runID := req.Msg.GetRunId()
	if !natsx.ValidID(runID) {
		return nil, invalidArgument("run id")
	}

	tenantKey, err := a.runTenant(ctx, runID)
	if err != nil {
		return nil, err
	}
	if tenantKey != c.tenantKey {
		return nil, runNotFound()
	}
	if err := agent.CallRunCancel(ctx, a.sender, tenantKey, runID); err != nil {
		return nil, cancelError(err)
	}
	return connect.NewResponse(&v1.CancelRunResponse{}), nil
}

// Approve answers a run's pending approval request from an app-signed approval
// command (§9). Every app requires app_approval and the issuer's pinned client
// certificate; there is no role-based path, and a missing app_approval is
// unauthenticated for every app (RM-2). The run record is the fail-closed
// ownership source: a missing, undecodable or mismatched record refuses the
// command. The decision is one CAS on the approval record through
// RunSignals/Transition (W3-2), never written by the gateway directly; the
// gateway then asks ApprovalDelivery to resolve the run's awakeable.
func (a *api) Approve(
	ctx context.Context,
	req *connect.Request[v1.ApproveRequest],
) (*connect.Response[v1.ApproveResponse], error) {
	if req.Msg.GetAppApproval() == "" {
		return nil, unauthenticated("an app approval command is required")
	}
	if a.app == nil {
		return nil, unauthenticated("App is not configured")
	}
	cmd, err := a.app.VerifyApproval(ctx, req.Msg.GetAppApproval(), time.Now(), a.replay)
	if err != nil {
		return nil, appAuthError(err, "the approval command was refused")
	}
	if err := requireIssuerCert(ctx, cmd.Iss, a.app); err != nil {
		return nil, err
	}
	if req.Msg.GetRunId() != cmd.Run ||
		req.Msg.GetApprovalId() != cmd.Approval ||
		req.Msg.GetApproved() != (cmd.Decision == "approve") ||
		req.Msg.GetConfirmation() != cmd.Confirmation {
		return nil, invalidArgument("the request does not match the approval command")
	}
	if !natsx.ValidID(cmd.Run) || !natsx.ValidID(cmd.Approval) || !appauth.ValidThreadID(cmd.Thread) {
		return nil, permissionDenied("the approval command was refused")
	}
	tenantKey := tenancy.KeyFor(cmd.Iss, cmd.Tenant)
	runRec, err := a.approvalRunRecord(ctx, cmd, tenantKey)
	if err != nil {
		return nil, err
	}
	approvals, err := a.approvalStore(ctx)
	if err != nil {
		return nil, permissionDenied("the approval command was refused")
	}
	approvalKey, err := approvalstate.Key(tenantKey, cmd.Run, cmd.Approval)
	if err != nil {
		return nil, permissionDenied("the approval command was refused")
	}
	objKey, err := runsignals.ObjectKey(tenantKey, cmd.Run)
	if err != nil {
		return nil, permissionDenied("the approval command was refused")
	}
	// The approval RECORD is the authority for the action hash and state. It is
	// written before approval.requested is published, so checking it covers the
	// window where the record exists and the event does not.
	rec, recErr := approvals.Get(ctx, approvalKey)
	switch {
	case recErr == nil:
		if rec.ActionHash == "" || rec.ActionHash != cmd.ActionHash {
			return nil, permissionDenied("the approval command was refused")
		}
	case errors.Is(recErr, approvalstate.ErrNotFound):
		// An absent record can never be decided; a pending event alone is not
		// enough to act on.
	default:
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("read the approval record"))
	}
	// A held, finished or cancelled run refuses a new decision. The one
	// exception is erratum E-3: a re-signed copy of an already-decided record
	// with the same decision and approver still answers the original success,
	// including after a continuation moved the record held -> decided.
	decidedSame := recErr == nil && rec.State == approvalstate.StateDecided &&
		rec.Decision == cmd.Decision && rec.Approver == cmd.Approver
	if runRec.State != runrecord.StateRunning && !decidedSame {
		return nil, approvalNotPending()
	}

	// A destructive action needs the runtime's phrase, not just a yes. The
	// pending approval is read from the run's events, so its phrase and action
	// hash cannot be supplied or altered by the caller.
	pending, perr := agent.PendingApproval(ctx, a.js, cmd.Run, cmd.Approval)
	switch {
	case perr == nil:
		if recErr != nil {
			return nil, approvalNotPending()
		}
		if pending.ActionHash == "" || pending.ActionHash != cmd.ActionHash {
			return nil, permissionDenied("the approval command was refused")
		}
		if cmd.Decision == "approve" {
			if pending.Exhausted() {
				// The attempt limit is spent: deny it through the same CAS and
				// delivery path, then answer that it is no longer pending.
				if err := a.decideApproval(ctx, cmd, approvalKey, objKey, approvals, "reject", agent.ReasonConfirmationFailed); err != nil {
					return nil, err
				}
				return nil, approvalNotPending()
			}
			if err := pending.CheckConfirmation(cmd.Confirmation); err != nil {
				if !errors.Is(err, agent.ErrConfirmationMismatch) {
					return nil, connect.NewError(connect.CodeUnavailable, errors.New("check the confirmation"))
				}
				if err := agent.RecordApprovalMismatch(ctx, a.js, tenantKey, cmd.Run, cmd.Approval); err != nil {
					return nil, connect.NewError(connect.CodeUnavailable, errors.New("record the failed confirmation"))
				}
				if pending.Mismatches+1 >= agent.MaxConfirmationAttempts {
					if err := a.decideApproval(ctx, cmd, approvalKey, objKey, approvals, "reject", agent.ReasonConfirmationFailed); err != nil {
						return nil, err
					}
				}
				return nil, connect.NewError(connect.CodeInvalidArgument, agent.ErrConfirmationMismatch)
			}
		}
	case errors.Is(perr, agent.ErrApprovalNotPending):
		if recErr != nil {
			return nil, approvalNotPending()
		}
		// Erratum E-3: only a re-delivery of an already-decided record with the
		// same decision and approver is allowed; a pending, held, cancelled,
		// expired or differently-decided record is refused. The hash was
		// verified against the record above.
		if rec.State == approvalstate.StateDecided &&
			rec.Decision == cmd.Decision && rec.Approver == cmd.Approver {
			if err := a.deliverApproval(ctx, approvalKey); err != nil {
				return nil, connect.NewError(connect.CodeUnavailable, errors.New("deliver the approval decision"))
			}
			return connect.NewResponse(&v1.ApproveResponse{}), nil
		}
		return nil, approvalNotPending()
	default:
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("read the run's pending approval"))
	}
	if err := a.decideApproval(ctx, cmd, approvalKey, objKey, approvals, cmd.Decision, ""); err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.ApproveResponse{}), nil
}

// decideApproval makes the one pending -> decided CAS through RunSignals, with
// its approval_resolved{decided} signal enqueued in the same handler, and asks
// ApprovalDelivery to resolve the run's awakeable. A re-signed copy of the
// same successful decision takes E-3's original-success path and re-sends the
// delivery (R4-3).
func (a *api) decideApproval(ctx context.Context, cmd appauth.ApprovalCommand, approvalKey, objKey string, approvals *approvalstate.Store, decision, outcome string) error {
	var result runsignals.TransitionResult
	resolved, err := runsignals.ApprovalResolved(cmd.Run, cmd.Approval, runsignals.OutcomeDecided)
	if err != nil {
		return permissionDenied("the approval command was refused")
	}
	tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := runsignals.CallTransition(tctx, a.sender, objKey, runsignals.TransitionInput{
		ApprovalKey:  approvalKey,
		From:         approvalstate.StatePending,
		To:           approvalstate.StateDecided,
		Author:       "approve:" + cmd.JTI,
		Decision:     decision,
		Approver:     cmd.Approver,
		Confirmation: cmd.Confirmation,
		Outcome:      outcome,
		Signals:      []runsignals.Signal{resolved},
	}, &result); err != nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("record the approval decision"))
	}
	if !result.Won {
		// Erratum E-3: the same decision re-signed after success is the
		// original success; re-send the delivery (R4-3).
		cur, getErr := approvals.Get(ctx, approvalKey)
		if getErr != nil || cur.State != approvalstate.StateDecided ||
			cur.ActionHash == "" || cur.ActionHash != cmd.ActionHash ||
			cur.Decision != decision || cur.Approver != cmd.Approver {
			return approvalNotPending()
		}
	}
	if err := a.deliverApproval(ctx, approvalKey); err != nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("deliver the approval decision"))
	}
	return nil
}

// approvalRunRecord reads and binds the durable run record for a signed
// approval command. Missing, undecodable or mismatched records fail closed
// with PermissionDenied; a run known to belong to another tenant key is
// NotFound, the same answer as an absent run.
func (a *api) approvalRunRecord(ctx context.Context, cmd appauth.ApprovalCommand, tenantKey tenancy.Key) (runrecord.Record, error) {
	records, err := a.runRecordStore(ctx)
	if err != nil {
		return runrecord.Record{}, permissionDenied("the approval command was refused")
	}
	rec, err := records.Get(ctx, tenantKey, cmd.Run)
	if errors.Is(err, runrecord.ErrNotFound) {
		if a.js != nil {
			actual, terr := a.runTenant(ctx, cmd.Run)
			if terr == nil && actual != tenantKey {
				return runrecord.Record{}, runNotFound()
			}
			if terr != nil && connect.CodeOf(terr) == connect.CodeNotFound {
				return runrecord.Record{}, runNotFound()
			}
		}
		return runrecord.Record{}, permissionDenied("the approval command was refused")
	}
	if err != nil {
		return runrecord.Record{}, permissionDenied("the approval command was refused")
	}
	internalThread := appauth.InternalThreadID(cmd.Iss, cmd.Thread)
	if rec.TenantKey != tenantKey ||
		rec.IssuerKey != tenancy.IssuerKeyFor(cmd.Iss) ||
		rec.AT != internalThread ||
		rec.MJTI != cmd.MJTI ||
		(rec.PendingApproval != "" && rec.PendingApproval != cmd.Approval) {
		return runrecord.Record{}, permissionDenied("the approval command was refused")
	}
	return rec, nil
}

// runRecordStore opens the runs KV for one gateway request.
func (a *api) runRecordStore(ctx context.Context) (*runrecord.Store, error) {
	if a.js == nil {
		return nil, errors.New("apigw: jetstream is not configured")
	}
	return runrecord.Open(ctx, a.js)
}

// approvalStore opens the approvals KV for one gateway request.
func (a *api) approvalStore(ctx context.Context) (*approvalstate.Store, error) {
	if a.js == nil {
		return nil, errors.New("apigw: jetstream is not configured")
	}
	return approvalstate.Open(ctx, a.js)
}

// deliverApproval asks the signed ApprovalDeliveryGate/Deliver to wake the
// run of the decided approval approvalKey. The gate verifies the gateway's
// caller token while this call waits, then sends the durable one-way
// ApprovalDelivery/Deliver from inside Restate. No idempotency key: a
// repeated delivery is harmless, and a predictable key would let anyone at
// the ingress cache a refusal under it (R3 Task 16g).
func (a *api) deliverApproval(ctx context.Context, approvalKey string) error {
	dctx, cancel := context.WithTimeout(ctx, deliverApprovalTimeout)
	defer cancel()
	return agent.CallApprovalDelivery(dctx, a.sender, approvalKey)
}

// deliverApprovalTimeout bounds the wait for ApprovalDeliveryGate/Deliver,
// which only verifies the caller and queues the delivery. A runtime that
// cannot answer in time gets Unavailable back to the app, which re-signs the
// same decision; the re-sent decision takes the re-delivery path (E-3).
const deliverApprovalTimeout = 10 * time.Second

// approvalNotFound is the one answer for an approval that is no longer pending,
// because it was already answered or timed out.
func approvalNotFound() error {
	return connect.NewError(connect.CodeFailedPrecondition, errors.New("approval_not_pending: approval is no longer pending"))
}

// approvalNotPending is the contract's §9 refusal name for a command whose
// approval is held, expired, cancelled, unknown or already decided differently.
func approvalNotPending() error { return approvalNotFound() }

// EndThread archives the thread's workspace and destroys its sandbox. The
// key is the caller's own tenant key plus the thread, so one tenant can never
// end another's thread.
func (a *api) EndThread(
	ctx context.Context,
	req *connect.Request[v1.EndThreadRequest],
) (*connect.Response[v1.EndThreadResponse], error) {
	c, err := callerFrom(ctx)
	if err != nil {
		return nil, err
	}
	threadID := req.Msg.GetThreadId()
	if isAppThreadID(threadID) {
		return nil, appThreadRefused()
	}
	if !natsx.ValidID(threadID) {
		return nil, invalidArgument("thread id")
	}
	if err := agent.CallThreadEnd(ctx, a.sender, agent.ThreadKey(c.tenantKey, threadID)); err != nil {
		return nil, senderError(err)
	}
	return connect.NewResponse(&v1.EndThreadResponse{}), nil
}

// GetArtifact streams one exported file. A path is a clean, relative workspace
// path; a run ID, when present, is checked against the run's events so another
// tenant's run is NotFound. With no run ID, the newest run in this tenant's
// thread that exported path is chosen from the object-store listing.
func (a *api) GetArtifact(
	ctx context.Context,
	req *connect.Request[v1.GetArtifactRequest],
	stream *connect.ServerStream[v1.ArtifactChunk],
) error {
	c, err := callerFrom(ctx)
	if err != nil {
		return err
	}
	threadID := req.Msg.GetThreadId()
	if isAppThreadID(threadID) {
		return appThreadArtifactRefused()
	}
	if !natsx.ValidID(threadID) {
		return invalidArgument("thread id")
	}
	runID := req.Msg.GetRunId()
	if runID != "" && !natsx.ValidID(runID) {
		return invalidArgument("run id")
	}
	artifactPath, err := cleanArtifactPath(req.Msg.GetPath())
	if err != nil {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("artifact path"))
	}

	store, err := natsx.WorkspaceBucket(ctx, a.js, c.tenantKey, a.keys)
	if err != nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("open the tenant's workspace"))
	}

	if runID != "" {
		tenantKey, err := a.runTenant(ctx, runID)
		if err != nil {
			return err
		}
		if tenantKey != c.tenantKey {
			return runNotFound()
		}
		key, err := a.runArtifact(ctx, store, c.tenantKey, threadID, runID, artifactPath)
		if err != nil {
			return err
		}
		return a.streamArtifact(ctx, stream, store, c.tenantKey, threadID, key, artifactPath)
	}

	key, err := a.latestArtifact(ctx, store, c.tenantKey, threadID, artifactPath)
	if err != nil {
		return err
	}
	return a.streamArtifact(ctx, stream, store, c.tenantKey, threadID, key, artifactPath)
}

// streamArtifact decrypts one exported object and streams it. Size is the
// recorded plaintext length, which the first chunk reports.
func (a *api) streamArtifact(
	ctx context.Context,
	stream *connect.ServerStream[v1.ArtifactChunk],
	store *natsx.SealedStore,
	tenantKey tenancy.Key,
	threadID, key, artifactPath string,
) error {
	info, err := store.Stat(ctx, tenantKey, threadID, key)
	if err != nil {
		if errors.Is(err, jetstream.ErrObjectNotFound) {
			return artifactNotFound()
		}
		return connect.NewError(connect.CodeUnavailable, errors.New("read the artifact"))
	}
	if info.Size > maxArtifactDownloadBytes {
		return connect.NewError(connect.CodeResourceExhausted, errors.New("artifact is larger than the download limit"))
	}
	obj, err := store.Get(ctx, tenantKey, threadID, key)
	if err != nil {
		if errors.Is(err, jetstream.ErrObjectNotFound) {
			return artifactNotFound()
		}
		return connect.NewError(connect.CodeUnavailable, errors.New("read the artifact"))
	}
	return streamSealed(stream, obj, info.Size, artifactPath)
}

// latestArtifact returns the newest key under artifacts/<thread>/ whose path
// below its run directory is artifactPath. When no export has that exact path
// and artifactPath is a bare file name, it looks for that name among the
// exports of the newest run that has any: a viewer that saw a run export
// "out/deck.pdf" can ask for "deck.pdf".
func (a *api) latestArtifact(ctx context.Context, store *natsx.SealedStore, tenantKey tenancy.Key, threadID, artifactPath string) (string, error) {
	infos, err := store.List(ctx, tenantKey)
	if err != nil {
		return "", connect.NewError(connect.CodeUnavailable, errors.New("list the tenant's artifacts"))
	}
	matches := threadArtifacts(infos, artifactPrefix(threadID))
	var (
		best     string
		bestTime time.Time
	)
	for _, m := range matches {
		if m.sub != artifactPath {
			continue
		}
		if best == "" || m.mod.After(bestTime) {
			best, bestTime = m.key, m.mod
		}
	}
	if best != "" {
		return best, nil
	}
	if !isBareArtifactName(artifactPath) {
		return "", artifactNotFound()
	}
	run := latestRun(matches)
	if run == "" {
		return "", artifactNotFound()
	}
	return oneBaseName(matches, run, artifactPath)
}

// runArtifact resolves artifactPath inside one run. A path with a directory is
// the run's key for it; a bare file name falls back to the run's export with
// that base name when no export has the exact path.
func (a *api) runArtifact(ctx context.Context, store *natsx.SealedStore, tenantKey tenancy.Key, threadID, runID, artifactPath string) (string, error) {
	if !isBareArtifactName(artifactPath) {
		return artifactKey(threadID, runID, artifactPath), nil
	}
	infos, err := store.List(ctx, tenantKey)
	if err != nil {
		return "", connect.NewError(connect.CodeUnavailable, errors.New("list the tenant's artifacts"))
	}
	matches := threadArtifacts(infos, artifactPrefix(threadID))
	for _, m := range matches {
		if m.run == runID && m.sub == artifactPath {
			return m.key, nil
		}
	}
	return oneBaseName(matches, runID, artifactPath)
}

// artifactMatch is one export under a thread's artifact prefix.
type artifactMatch struct {
	key string
	run string
	// sub is the path below artifacts/<thread>/<run>/.
	sub string
	mod time.Time
}

// threadArtifacts keeps the objects under the thread's prefix, dropping a key
// whose run is not an ID. Another thread's or tenant's objects never enter the
// slice: the prefix is the only source.
func threadArtifacts(infos []natsx.ObjectInfo, prefix string) []artifactMatch {
	var matches []artifactMatch
	for _, info := range infos {
		name := info.Name
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		run, sub, ok := strings.Cut(strings.TrimPrefix(name, prefix), "/")
		if !ok || !natsx.ValidID(run) {
			continue
		}
		matches = append(matches, artifactMatch{key: name, run: run, sub: sub, mod: info.ModTime})
	}
	return matches
}

// latestRun is the run of the newest export under the thread's prefix: the run
// a bare-name request searches when it names none.
func latestRun(matches []artifactMatch) string {
	latest := ""
	var latestTime time.Time
	for _, m := range matches {
		if latest == "" || m.mod.After(latestTime) {
			latest, latestTime = m.run, m.mod
		}
	}
	return latest
}

// oneBaseName returns the one export of run whose base name is name. Several
// matches are refused with the paths named, so the caller can ask for one
// rather than have the gateway choose.
func oneBaseName(matches []artifactMatch, run, name string) (string, error) {
	var found []artifactMatch
	for _, m := range matches {
		if m.run == run && path.Base(m.sub) == name {
			found = append(found, m)
		}
	}
	switch len(found) {
	case 0:
		return "", artifactNotFound()
	case 1:
		return found[0].key, nil
	}
	// Name the exports in the order the run wrote them, which is the order a
	// viewer saw them announced.
	sort.Slice(found, func(i, j int) bool {
		if !found[i].mod.Equal(found[j].mod) {
			return found[i].mod.Before(found[j].mod)
		}
		return found[i].sub < found[j].sub
	})
	paths := make([]string, len(found))
	for i, m := range found {
		paths[i] = m.sub
	}
	return "", connect.NewError(connect.CodeFailedPrecondition,
		fmt.Errorf("several exports are named %q: %s — ask for one of them", name, strings.Join(paths, ", ")))
}

// isBareArtifactName reports whether p names a file with no directory part: the
// form a viewer may ask for without knowing where the run put it.
func isBareArtifactName(p string) bool {
	return p != "" && !strings.Contains(p, "/")
}

// streamSealed sends one decrypted object in fixed-size chunks. The first
// chunk names the file and its total size; a stream that fails mid-file is a
// transport error, which Connect ends the stream with.
func streamSealed(stream *connect.ServerStream[v1.ArtifactChunk], obj io.ReadCloser, total int64, p string) error {
	defer func() { _ = obj.Close() }()
	buf := make([]byte, artifactChunkBytes)
	first := true
	for {
		n, err := obj.Read(buf)
		if n > 0 {
			chunk := &v1.ArtifactChunk{Data: buf[:n]}
			if first {
				chunk.TotalSize = total
				chunk.Name = path.Base(p)
				first = false
			}
			if serr := stream.Send(chunk); serr != nil {
				return serr
			}
		}
		if errors.Is(err, io.EOF) {
			if first {
				if serr := stream.Send(&v1.ArtifactChunk{TotalSize: total, Name: path.Base(p)}); serr != nil {
					return serr
				}
			}
			return nil
		}
		if err != nil {
			return connect.NewError(connect.CodeUnavailable, errors.New("read the artifact"))
		}
	}
}

// cleanArtifactPath accepts only a clean relative path with no empty, "." or
// ".." segment. That is what keeps /get inside artifacts/<thread>/<run>/.
func cleanArtifactPath(p string) (string, error) {
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "\\") {
		return "", errors.New("artifact path")
	}
	for _, segment := range strings.Split(p, "/") {
		switch segment {
		case "", ".", "..":
			return "", errors.New("artifact path")
		}
	}
	if !fs.ValidPath(p) {
		return "", errors.New("artifact path")
	}
	return p, nil
}

func artifactPrefix(threadID string) string {
	return "artifacts/" + threadID + "/"
}

func artifactKey(threadID, runID, artifactPath string) string {
	return natsx.ArtifactKey(threadID, runID, artifactPath)
}

// artifactNotFound is the one answer for a missing artifact and for one that
// belongs to another thread or tenant: the caller learns nothing about the
// difference.
func artifactNotFound() error {
	return connect.NewError(connect.CodeNotFound, errors.New("artifact not found"))
}

// runTenant returns the tenant key of the run's most recent event. Every event
// of one run carries the same tenant key, so this is the ownership check the
// gateway makes from the run's events, without opening a stream that a run with
// no events would hold open.
func (a *api) runTenant(ctx context.Context, runID string) (tenancy.Key, error) {
	stream, err := a.js.Stream(ctx, natsx.StreamRunEvents)
	if err != nil {
		return tenancy.Key{}, connect.NewError(connect.CodeUnavailable, errors.New("open the run events stream"))
	}
	msg, err := stream.GetLastMsgForSubject(ctx, events.Subject(runID))
	if err != nil {
		if errors.Is(err, jetstream.ErrMsgNotFound) || errors.Is(err, nats.ErrMsgNotFound) {
			return tenancy.Key{}, runNotFound()
		}
		return tenancy.Key{}, connect.NewError(connect.CodeUnavailable, errors.New("read the run's events"))
	}
	var e events.Event
	if err := json.Unmarshal(msg.Data, &e); err != nil {
		return tenancy.Key{}, connect.NewError(connect.CodeInternal, errors.New("decode a run event"))
	}
	key, err := tenancy.ParseKey(e.TenantKey.String())
	if err != nil {
		return tenancy.Key{}, connect.NewError(connect.CodeInternal, errors.New("decode a run event"))
	}
	return key, nil
}

// allowsModel reports whether the gateway may forward model to the runtime.
// An empty allowlist allows no choice at all: the default still works, because
// a message that names none is the runtime's to resolve.
func (a *api) allowsModel(model string) bool {
	return slices.Contains(a.models, model)
}

// modelList is the allowlist as an error message reads it.
func (a *api) modelList() string {
	if len(a.models) == 0 {
		return "(none configured)"
	}
	return strings.Join(a.models, ", ")
}

// runNotFound is the one answer for a run that does not exist and for a run
// that belongs to someone else: the caller learns nothing about the difference.
func runNotFound() error {
	return connect.NewError(connect.CodeNotFound, errors.New("run not found"))
}

// cancelError maps an ingress failure onto a Connect code without forwarding
// the ingress body: an unknown run is NotFound, Run/Cancel's run_not_held
// (409) FailedPrecondition so the caller knows its cancel lost, an invalid
// run record (422) Internal, anything else Unavailable.
func cancelError(err error) error {
	var httpErr *restatex.HTTPError
	if errors.As(err, &httpErr) {
		switch httpErr.Status {
		case http.StatusNotFound:
			return runNotFound()
		case http.StatusConflict:
			// Run/Cancel's run_not_held: the run was held, and a continuation
			// or the hold's expiry decided its approval before the cancel did.
			return connect.NewError(connect.CodeFailedPrecondition,
				errors.New("the run is no longer held: a continuation or the hold's expiry decided its approval first"))
		case http.StatusUnprocessableEntity:
			return connect.NewError(connect.CodeInternal, errors.New("the run cannot be cancelled: its run record is invalid"))
		}
		return connect.NewError(
			connect.CodeUnavailable,
			fmt.Errorf("run ingress returned %d", httpErr.Status),
		)
	}
	return connect.NewError(connect.CodeUnavailable, errors.New("cancel call failed"))
}

// WatchRun replays a run's events after the requested sequence and follows them
// live. The stream ends after RUN_FINISHED or RUN_ERROR, which events.Replay
// closes the channel on.
//
// Every app authenticates with a fresh watch token in Authorization: Bearer and
// mTLS with the issuer's pinned certificate (§2.2). The token is checked once,
// when the stream opens; an open stream is not cut at exp. The run must belong
// to the tenant key of the token's (iss, tenant), otherwise the answer is the
// same NotFound as for an absent run. There is no run-token path.
func (a *api) WatchRun(
	ctx context.Context,
	req *connect.Request[v1.WatchRunRequest],
	stream *connect.ServerStream[v1.RunEvent],
) error {
	if a.app == nil {
		return unauthenticated("App is not configured")
	}
	raw, ok := bearerToken(req.Header())
	if !ok {
		return unauthenticated("a watch token is required")
	}
	token, err := a.app.VerifyWatch(ctx, raw, a.now(), a.replay)
	if err != nil {
		return appAuthError(err, "the watch token was refused")
	}
	if err := requireIssuerCert(ctx, token.Iss, a.app); err != nil {
		return err
	}
	if !natsx.ValidID(token.Tenant) {
		return unauthenticated("the watch token was refused")
	}
	runID := req.Msg.GetRunId()
	if !natsx.ValidID(runID) {
		return invalidArgument("run id")
	}
	if token.Run != runID {
		return runNotFound()
	}

	tenantKey := tenancy.KeyFor(token.Iss, token.Tenant)
	records, err := a.runRecordStore(ctx)
	if err != nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("read the run's record"))
	}
	rec, err := records.Get(ctx, tenantKey, runID)
	if errors.Is(err, runrecord.ErrNotFound) {
		return runNotFound()
	}
	if err != nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("read the run's record"))
	}
	// The lookup is already keyed by tenantKey, so a well-formed record always
	// matches; this comparison is defence in depth against a record returned with
	// another identity.
	if rec.TenantKey != tenantKey || rec.IssuerKey != tenancy.IssuerKeyFor(token.Iss) {
		return runNotFound()
	}
	if !a.reserveWatchStream(token.Iss) {
		return connect.NewError(connect.CodeResourceExhausted,
			errors.New("too many watch streams for this issuer"))
	}
	defer a.releaseWatchStream(token.Iss)
	lease, err := acquireWatchLease(ctx, a.js, tenantKey, runID)
	if err != nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("watch lease is unavailable"))
	}
	defer lease.Close(ctx)

	// Events past retention answer events_expired, never an empty or silent
	// stream (§17).
	expired, err := watchExpired(ctx, a.js, runID, req.Msg.GetAfterSeq(), rec)
	if err != nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("read the run's events"))
	}
	if expired {
		return errEventsExpired()
	}
	// The stream closes after the run's final event (Replay ends there) and at
	// the latest at the run's maximum end, or held_until for a held run.
	var deadline <-chan time.Time
	if end := watchDeadline(rec); !end.IsZero() {
		timer := time.NewTimer(max(end.Sub(a.now()), 0))
		defer timer.Stop()
		deadline = timer.C
	}

	ch, err := events.Replay(ctx, a.js, runID, req.Msg.GetAfterSeq())
	if err != nil {
		if errors.Is(err, natsx.ErrInvalidID) {
			return invalidArgument("run id")
		}
		return connect.NewError(connect.CodeUnavailable, errors.New("subscribe to the run's events"))
	}

	first := true
	for {
		select {
		case <-lease.Lost():
			return watchReplaced()
		default:
		}
		select {
		case <-ctx.Done():
			return nil
		case <-deadline:
			return nil
		case <-lease.Lost():
			return watchReplaced()
		case e, ok := <-ch:
			if !ok {
				return nil
			}
			// The run's owner is decided by its record and its events: nothing is
			// sent to a caller from another tenant.
			if first {
				first = false
				if e.TenantKey != tenantKey {
					return runNotFound()
				}
			}
			if err := deliverWatchEvent(lease.Lost(), e, stream.Send); err != nil {
				return err
			}
		}
	}
}

// deliverWatchEvent sends one event unless this stream's lease was lost first.
// The non-blocking check sits immediately before the send: the inner select can
// have picked this event over a ready lost-lease case, so without it one event
// could go out after the stream was replaced.
func deliverWatchEvent(lost <-chan struct{}, e events.Event, send func(*v1.RunEvent) error) error {
	select {
	case <-lost:
		return watchReplaced()
	default:
	}
	return send(toRunEvent(e))
}

// watchReplaced is the one answer for a stream displaced by a newer watch on the
// same run. It names no identifier.
func watchReplaced() error {
	return connect.NewError(connect.CodeAborted, errors.New("replaced by a newer watch"))
}

// validateMessages rejects a conversation the runtime cannot safely model. The
// caller owns the history, so this is the one place its shape is checked: the
// runtime's system prompt is not the caller's to set, and the last message must
// be the new user turn.
func validateMessages(messages []*v1.Message) error {
	switch {
	case len(messages) == 0:
		return invalidMessage("messages must not be empty")
	case len(messages) > maxMessages:
		return invalidMessage("too many messages (maximum 500)")
	}

	total := 0
	for _, m := range messages {
		switch m.GetRole() {
		case "user", "assistant", "tool":
		default:
			return invalidMessage("message role must be user, assistant or tool")
		}
		total += len(m.GetContent())
		for _, call := range m.GetToolCalls() {
			total += len(call.GetArgumentsJson())
		}
		if total > maxMessageBytes {
			return invalidMessage("messages exceed 2 MiB")
		}
	}

	last := messages[len(messages)-1]
	if last.GetRole() != "user" {
		return invalidMessage("the last message must be from the user")
	}
	if strings.TrimSpace(last.GetContent()) == "" {
		return invalidMessage("the last user message must not be empty")
	}
	if err := validateHistoryStructure(messages); err != nil {
		return err
	}
	return nil
}

// validateHistoryStructure checks the tool-call graph the caller sent. The
// caller owns its history, so it can hand back an orphaned result, two results
// for one call, or arguments that were never JSON; some model providers answer
// such a history with a 400 that names no cause, so it is refused here instead.
//
// A tool call is only usable by a tool message that comes after it, which is
// why the calls are collected as the conversation is walked in order.
func validateHistoryStructure(messages []*v1.Message) error {
	answered := make(map[string]bool, len(messages))
	for _, m := range messages {
		switch m.GetRole() {
		case "assistant":
			for _, call := range m.GetToolCalls() {
				if !json.Valid([]byte(call.GetArgumentsJson())) {
					return invalidMessage("a tool call's arguments must be valid JSON")
				}
				if _, seen := answered[call.GetId()]; !seen {
					answered[call.GetId()] = false
				}
			}
		case "tool":
			seen, ok := answered[m.GetToolCallId()]
			switch {
			case !ok:
				return invalidMessage("a tool message answers no earlier tool call")
			case seen:
				return invalidMessage("a tool call has more than one result")
			}
			answered[m.GetToolCallId()] = true
		}
	}
	return nil
}

// invalidMessage is an InvalidArgument with a short, content-free reason.
func invalidMessage(reason string) error {
	return connect.NewError(connect.CodeInvalidArgument, errors.New(reason))
}

// toLLMMessages maps the caller's conversation onto the model's message shape.
// A message's ID does not cross into the run; its label does, because the run
// sizes its own label from the conversation. Neither reaches the model: the llm
// client encodes only the role, content and tool call.
func toLLMMessages(messages []*v1.Message) []llm.Message {
	out := make([]llm.Message, 0, len(messages))
	for _, m := range messages {
		message := llm.Message{
			Role:       m.GetRole(),
			Content:    m.GetContent(),
			ToolCallID: m.GetToolCallId(),
			Label:      m.GetLabel(),
		}
		for _, call := range m.GetToolCalls() {
			message.ToolCalls = append(message.ToolCalls, llm.ToolCall{
				ID:        call.GetId(),
				Name:      call.GetName(),
				Arguments: json.RawMessage(call.GetArgumentsJson()),
			})
		}
		out = append(out, message)
	}
	return out
}

// preparedDevFile is one validated dev file, still in memory.
type preparedDevFile struct {
	name    string
	content []byte
}

// prepareDevFiles validates and decrypts every dev file without writing
// anything. Splitting it from the store lets the gateway refuse a duplicate
// name or an unacceptable input URL before the first object is staged.
func (a *api) prepareDevFiles(files []*v1.DevFile) ([]preparedDevFile, error) {
	if len(files) == 0 {
		return nil, nil
	}

	prepared := make([]preparedDevFile, len(files))
	var total int64
	for i, f := range files {
		content, err := agex.DecryptIfEncrypted(f.GetContent(), a.inputIdentity)
		if err != nil {
			// An input the app encrypted to us but we cannot open is refused
			// here; staging it as ciphertext would fail the run later, after
			// the user has waited for a sandbox.
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("encrypted input cannot be decrypted"))
		}
		total += int64(len(content))
		if total > a.maxDevFileBytes {
			return nil, connect.NewError(
				connect.CodeResourceExhausted,
				fmt.Errorf("dev files exceed %d bytes", a.maxDevFileBytes),
			)
		}
		name, ok := baseName(f.GetName())
		if !ok {
			return nil, connect.NewError(
				connect.CodeInvalidArgument,
				fmt.Errorf("dev file name %q is not a plain file name", f.GetName()),
			)
		}
		prepared[i] = preparedDevFile{name: name, content: content}
	}
	return prepared, nil
}

// inputFilesOf maps the wire type to the fetch package's input.
func inputFilesOf(files []*v1.InputFile) []inputfetch.File {
	if len(files) == 0 {
		return nil
	}
	out := make([]inputfetch.File, len(files))
	for i, f := range files {
		out[i] = inputfetch.File{Name: f.GetName(), URL: f.GetUrl(), SHA256: f.GetSha256()}
	}
	return out
}

// uniqueInputNames refuses an input whose workspace name a dev file already
// uses, and an input listed twice. The two lists share one workspace.
func uniqueInputNames(dev []preparedDevFile, inputs []inputfetch.File) error {
	seen := make(map[string]struct{}, len(dev)+len(inputs))
	for _, file := range dev {
		seen[file.name] = struct{}{}
	}
	for _, file := range inputs {
		if _, dup := seen[file.Name]; dup {
			return connect.NewError(
				connect.CodeInvalidArgument,
				fmt.Errorf("file name %q is used more than once in this request", file.Name),
			)
		}
		seen[file.Name] = struct{}{}
	}
	return nil
}

// inputError maps an inputfetch refusal onto a Connect code. The typed error is
// passed through unchanged, so the caller sees the file's name and never the
// URL: inputfetch wraps no underlying cause.
func inputError(err error) error {
	var typed *inputfetch.Error
	if !errors.As(err, &typed) {
		return connect.NewError(connect.CodeUnavailable, errors.New("input files could not be fetched"))
	}
	code := connect.CodeInvalidArgument
	switch typed.Kind {
	case inputfetch.KindRefused:
		code = connect.CodeFailedPrecondition
	case inputfetch.KindTooLarge:
		code = connect.CodeResourceExhausted
	case inputfetch.KindUnavailable:
		code = connect.CodeUnavailable
	}
	return connect.NewError(code, typed)
}

// stageFiles validates every dev file and input, then stages them into the
// tenant's workspace bucket under "uploads/<thread>/<random>/<base name>".
//
// Nothing is written until both lists have passed validation. If an input
// fails part-way, inputfetch deletes its own objects and this function deletes
// the dev files it already stored, so a refused request leaves nothing staged.
func (a *api) stageFiles(
	ctx context.Context,
	tenantKey tenancy.Key,
	threadID string,
	appName telemetry.AppName,
	dev []*v1.DevFile,
	inputFiles []*v1.InputFile,
) ([]sandboxproto.StageFile, []inputfetch.Stored, error) {
	prepared, err := a.prepareDevFiles(dev)
	if err != nil {
		return nil, nil, err
	}
	requested := inputFilesOf(inputFiles)
	if len(requested) > 0 && a.inputs == nil {
		return nil, nil, connect.NewError(
			connect.CodeFailedPrecondition,
			errors.New("input files are not configured"),
		)
	}
	if err := uniqueInputNames(prepared, requested); err != nil {
		return nil, nil, err
	}
	if len(requested) > 0 {
		if err := a.inputs.Validate(requested); err != nil {
			return nil, nil, inputError(err)
		}
	}
	if len(prepared) == 0 && len(requested) == 0 {
		return nil, nil, nil
	}

	store, err := natsx.WorkspaceBucket(ctx, a.js, tenantKey, a.keys)
	if err != nil {
		return nil, nil, connect.NewError(connect.CodeInternal, errors.New("open the tenant's workspace"))
	}

	staged := make([]sandboxproto.StageFile, 0, len(prepared)+len(requested))
	devKeys := make([]string, 0, len(prepared))
	for _, file := range prepared {
		dir, err := randomName()
		if err != nil {
			return nil, nil, connect.NewError(connect.CodeInternal, errors.New("generate an upload path"))
		}
		key := uploadsPrefix + threadID + "/" + dir + "/" + file.name
		// The upload is age-decrypted above; the sealed store is what
		// envelope-encrypts the plaintext for the workspace. Neither raw
		// plaintext nor age ciphertext reaches the bucket.
		if _, err := store.Put(ctx, tenantKey, threadID, key, bytes.NewReader(file.content)); err != nil {
			return nil, nil, connect.NewError(connect.CodeInternal, errors.New("store an uploaded file"))
		}
		devKeys = append(devKeys, key)
		staged = append(staged, sandboxproto.StageFile{ObjectKey: key, Path: file.name})
	}

	if len(requested) == 0 {
		return staged, nil, nil
	}
	stored, err := a.inputs.FetchForApp(ctx, appName, store, tenantKey, threadID, uploadsPrefix+threadID+"/", requested)
	if err != nil {
		deleteStaged(ctx, store, tenantKey, threadID, devKeys)
		return nil, nil, inputError(err)
	}
	for _, one := range stored {
		staged = append(staged, sandboxproto.StageFile{ObjectKey: one.ObjectKey, Path: one.Name})
	}
	return staged, stored, nil
}

// deleteStaged removes objects this request stored before a later step failed.
// It runs detached from the caller's cancellation, so a timed-out request still
// cleans up after itself.
func deleteStaged(ctx context.Context, store *natsx.SealedStore, tenantKey tenancy.Key, threadID string, keys []string) {
	if len(keys) == 0 {
		return
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	for _, key := range keys {
		_ = store.Delete(cleanupCtx, tenantKey, threadID, key)
	}
}

// baseName reduces a client-supplied file name to one path segment. Windows and
// POSIX separators are normalised before filepath.Base, so neither "../../x"
// nor "..\\x" can address a directory outside the thread's upload prefix.
func baseName(name string) (string, bool) {
	base := filepath.Base(strings.ReplaceAll(name, `\`, "/"))
	switch {
	case base == "" || base == "." || base == ".." || base == "/":
		return "", false
	case len(base) > maxNameBytes:
		return "", false
	}
	for i := 0; i < len(base); i++ {
		if base[i] < 0x20 || base[i] == 0x7f {
			return "", false
		}
	}
	return base, true
}

// randomName returns a fresh hex identifier for one upload directory.
func randomName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// toRunEvent maps a stored event onto the wire type, passing the AG-UI payload
// through unchanged.
func toRunEvent(e events.Event) *v1.RunEvent {
	return &v1.RunEvent{
		Seq:         e.Seq,
		Type:        string(e.Type),
		StepId:      e.StepID,
		Attempt:     e.Attempt,
		PayloadJson: string(e.Payload),
		Ts:          timestamppb.New(e.TS),
	}
}

// invalidArgument refuses a field that failed natsx.ValidID. It names the field
// and never echoes the value.
func invalidArgument(field string) error {
	return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("%s: %w", field, natsx.ErrInvalidID))
}

// senderError maps an ingress failure onto a Connect code. The ingress body is
// not forwarded: it is for the gateway's operator, not for the caller.
func senderError(err error) error {
	var httpErr *restatex.HTTPError
	if errors.As(err, &httpErr) {
		switch httpErr.Status {
		case http.StatusConflict:
			// The thread already has an active run; the caller waits for it.
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("run in progress"))
		case http.StatusBadRequest, http.StatusUnprocessableEntity:
			return connect.NewError(
				connect.CodeInvalidArgument,
				fmt.Errorf("thread refused the message: %d", httpErr.Status),
			)
		}
		return connect.NewError(
			connect.CodeUnavailable,
			fmt.Errorf("thread ingress returned %d", httpErr.Status),
		)
	}
	return connect.NewError(connect.CodeUnavailable, errors.New("thread call failed"))
}
