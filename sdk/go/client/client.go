// Package client is the typed Go client for the app-runtime-v1 Connect API.
// It sends app-signed objects (or signs them with a core.Signer) and supports
// the app's mTLS client certificate. Signing stays in sdk/go/core: this
// package only maps protobuf requests to the core's digests and attaches the
// resulting tokens.
//
// Invariant: no secret (private key, token, presigned URL or file content)
// appears in an error string. Errors are generic or wrap a core rule name.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"connectrpc.com/connect"

	"github.com/laenenai/agent-runtime/sdk/go/core"
	threadsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/threads/v1"
	threadsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/threads/v1/v1connect"
	runtimev1 "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/v1"
	runtimeconnect "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/v1/agentruntimev1connect"
)

var (
	errConfig      = errors.New("client: invalid configuration")
	errSign        = errors.New("client: signing failed")
	errRequest     = errors.New("client: invalid request")
	errRunStatus   = errors.New("client: run status request failed")
	getRunStatusOp = "/laenenai.agentruntime.v1.RunService/GetRunStatus"
)

type options struct {
	httpClient connect.HTTPClient
	tlsConfig  *tls.Config
	clientCert *tls.Certificate
}

// Option configures a Client.
type Option func(*options) error

// WithHTTPClient uses hc for Connect calls and raw transport calls. It is
// useful for tests and for a caller that already configured transport.
func WithHTTPClient(hc connect.HTTPClient) Option {
	return func(o *options) error {
		if hc == nil {
			return errConfig
		}
		o.httpClient = hc
		return nil
	}
}

// WithTLSConfig sets the base TLS configuration. The client enforces TLS 1.3
// (contract §3.4).
func WithTLSConfig(cfg *tls.Config) Option {
	return func(o *options) error {
		if cfg == nil {
			return errConfig
		}
		o.tlsConfig = cfg.Clone()
		return nil
	}
}

// WithClientCertificate configures the app's mTLS client certificate.
func WithClientCertificate(cert tls.Certificate) Option {
	return func(o *options) error {
		if len(cert.Certificate) == 0 {
			return errConfig
		}
		o.clientCert = &cert
		return nil
	}
}

// Client is the typed app-runtime client. It is safe for concurrent use.
type Client struct {
	baseURL string
	http    connect.HTTPClient
	threads threadsconnect.ThreadServiceClient
	runs    runtimeconnect.RunServiceClient
	control runtimeconnect.ControlServiceClient
}

// New creates a client for baseURL. Without options it uses an HTTP/1.1
// transport with TLS 1.3 minimum and no client certificate; pass
// WithClientCertificate for production app calls.
func New(baseURL string, opts ...Option) (*Client, error) {
	baseURL = strings.TrimRight(baseURL, "/")
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return nil, errConfig
	}
	var cfg options
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(&cfg); err != nil {
			return nil, err
		}
	}
	hc := cfg.httpClient
	if hc == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		tlsCfg := cfg.tlsConfig
		if tlsCfg == nil {
			tlsCfg = &tls.Config{}
		}
		tlsCfg.MinVersion = tls.VersionTLS13
		if cfg.clientCert != nil {
			tlsCfg.Certificates = append(append([]tls.Certificate(nil), tlsCfg.Certificates...), *cfg.clientCert)
		}
		transport.TLSClientConfig = tlsCfg
		hc = &http.Client{Transport: transport}
	}
	return &Client{
		baseURL: baseURL,
		http:    hc,
		threads: threadsconnect.NewThreadServiceClient(hc, baseURL),
		runs:    runtimeconnect.NewRunServiceClient(hc, baseURL),
		control: runtimeconnect.NewControlServiceClient(hc, baseURL),
	}, nil
}

func signObject(signer *core.Signer, typ string, claims any) (string, error) {
	if signer == nil {
		return "", errSign
	}
	raw, err := signer.Sign(typ, claims)
	if err != nil {
		return "", err
	}
	return raw, nil
}

// CreateThread sends an already-signed app-thread-settings+jwt document.
func (c *Client) CreateThread(ctx context.Context, signedSettings string) (*threadsv1.CreateThreadResponse, error) {
	if signedSettings == "" {
		return nil, errRequest
	}
	res, err := c.threads.CreateThread(ctx, connect.NewRequest(&threadsv1.CreateThreadRequest{Settings: signedSettings}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// CreateThreadWithSigner signs settings with signer and creates the thread.
func (c *Client) CreateThreadWithSigner(ctx context.Context, signer *core.Signer, settings core.Settings) (*threadsv1.CreateThreadResponse, error) {
	raw, err := signObject(signer, core.TypThreadSettings, settings)
	if err != nil {
		return nil, err
	}
	return c.CreateThread(ctx, raw)
}

// UpdateThreadSettings sends an already-signed app-thread-settings+jwt
// document with a newer settings_version.
func (c *Client) UpdateThreadSettings(ctx context.Context, signedSettings string) (*threadsv1.UpdateThreadSettingsResponse, error) {
	if signedSettings == "" {
		return nil, errRequest
	}
	res, err := c.threads.UpdateThreadSettings(ctx, connect.NewRequest(&threadsv1.UpdateThreadSettingsRequest{Settings: signedSettings}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// UpdateThreadSettingsWithSigner signs settings with signer and updates the
// thread's settings document.
func (c *Client) UpdateThreadSettingsWithSigner(ctx context.Context, signer *core.Signer, settings core.Settings) (*threadsv1.UpdateThreadSettingsResponse, error) {
	raw, err := signObject(signer, core.TypThreadSettings, settings)
	if err != nil {
		return nil, err
	}
	return c.UpdateThreadSettings(ctx, raw)
}

// SendMessageRequest is one SendMessage call. When passed to SendMessage, the
// token claims fields (Iss, Aud, Sub, Tenant, SettingsVersion, Agent, Grant,
// Ctx) build the message token whose digests are derived from exactly
// Messages, InputFiles and OutputGrant.
type SendMessageRequest struct {
	ThreadID     string
	Messages     []*runtimev1.Message
	InputFiles   []*runtimev1.InputFile
	Continuation *threadsv1.Continuation
	OutputGrant  *threadsv1.OutputGrant

	Iss             string
	Aud             string
	Sub             string
	Tenant          string
	SettingsVersion uint64
	Agent           string
	Grant           string
	Ctx             map[string]string
	Lifetime        time.Duration
	JTI             string
	Now             time.Time
}

func (r SendMessageRequest) proto() *threadsv1.SendMessageRequest {
	return &threadsv1.SendMessageRequest{
		ThreadId:     r.ThreadID,
		Messages:     r.Messages,
		InputFiles:   r.InputFiles,
		Continuation: r.Continuation,
		OutputGrant:  r.OutputGrant,
	}
}

// SendMessage signs an app-message+jwt over exactly the request's messages,
// input files and output grant, then starts the run.
func (c *Client) SendMessage(ctx context.Context, signer *core.Signer, req SendMessageRequest) (*threadsv1.SendMessageResponse, error) {
	if signer == nil {
		return nil, errSign
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now()
	}
	inputs := digestInputs(req.InputFiles)
	grant, err := digestOutputGrant(req.OutputGrant)
	if err != nil {
		return nil, err
	}
	token, err := core.NewMessageToken(core.MessageTokenRequest{
		Iss:             req.Iss,
		Aud:             req.Aud,
		Sub:             req.Sub,
		Tenant:          req.Tenant,
		Thread:          req.ThreadID,
		SettingsVersion: req.SettingsVersion,
		Agent:           req.Agent,
		Grant:           req.Grant,
		Ctx:             req.Ctx,
		Messages:        digestMessages(req.Messages),
		Inputs:          inputs,
		OutputGrant:     grant,
		Lifetime:        req.Lifetime,
		JTI:             req.JTI,
	}, now)
	if err != nil {
		return nil, err
	}
	raw, err := signObject(signer, core.TypMessage, token)
	if err != nil {
		return nil, err
	}
	return c.sendMessage(ctx, raw, req)
}

// SendMessageWithToken starts a run with an already-signed app-message+jwt.
func (c *Client) SendMessageWithToken(ctx context.Context, token string, req SendMessageRequest) (*threadsv1.SendMessageResponse, error) {
	if token == "" {
		return nil, errRequest
	}
	return c.sendMessage(ctx, token, req)
}

func (c *Client) sendMessage(ctx context.Context, token string, req SendMessageRequest) (*threadsv1.SendMessageResponse, error) {
	creq := connect.NewRequest(req.proto())
	creq.Header().Set("Authorization", "Bearer "+token)
	res, err := c.threads.SendMessage(ctx, creq)
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// digestMessages maps request messages onto the core's canonical messages
// form: every field present, defaults written out (contract §2.4).
func digestMessages(messages []*runtimev1.Message) []core.DigestMessage {
	out := make([]core.DigestMessage, 0, len(messages))
	for _, m := range messages {
		dm := core.DigestMessage{
			ID:         m.GetId(),
			Role:       m.GetRole(),
			Content:    m.GetContent(),
			ToolCallID: m.GetToolCallId(),
			Label:      m.GetLabel(),
			ToolCalls:  make([]core.ToolCall, 0, len(m.GetToolCalls())),
		}
		for _, call := range m.GetToolCalls() {
			dm.ToolCalls = append(dm.ToolCalls, core.ToolCall{
				ID:            call.GetId(),
				Name:          call.GetName(),
				ArgumentsJSON: call.GetArgumentsJson(),
			})
		}
		out = append(out, dm)
	}
	return out
}

// digestInputs maps input files onto the core's canonical input manifest
// entries, sorting and deduplicating compartments the way the runtime does.
func digestInputs(files []*runtimev1.InputFile) []core.InputEntry {
	if len(files) == 0 {
		return nil
	}
	out := make([]core.InputEntry, 0, len(files))
	for _, f := range files {
		out = append(out, core.InputEntry{
			Set:    "input",
			Name:   f.GetName(),
			SHA256: f.GetSha256(),
			Label: core.Label{
				Level:        f.GetLevel(),
				Compartments: sortedUnique(f.GetCompartments()),
			},
		})
	}
	return out
}

func sortedUnique(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// digestOutputGrant maps a request output grant onto the core's canonical
// outputs form: ordered form fields, whole-second expiry, every member
// present (contract §2.4).
func digestOutputGrant(raw *threadsv1.OutputGrant) (*core.OutputGrant, error) {
	if raw == nil {
		return nil, nil
	}
	expires := raw.GetExpires()
	if expires == nil {
		return nil, errRequest
	}
	t := expires.AsTime()
	if t.Nanosecond() != 0 {
		return nil, errRequest
	}
	fields := make([]core.FormField, 0, len(raw.GetFields()))
	seen := make(map[string]struct{}, len(raw.GetFields()))
	for _, f := range raw.GetFields() {
		if _, dup := seen[f.GetName()]; dup {
			return nil, errRequest
		}
		seen[f.GetName()] = struct{}{}
		fields = append(fields, core.FormField{Name: f.GetName(), Value: f.GetValue()})
	}
	return &core.OutputGrant{
		URL:         raw.GetUrl(),
		Fields:      fields,
		MaxBytes:    raw.GetMaxBytes(),
		ExpiresUnix: t.Unix(),
		Recipient:   raw.GetRecipient(),
	}, nil
}

// ApproveRequest is one approval answer. RunID, ApprovalID and Approved must
// match the signed app-approval+jwt.
type ApproveRequest struct {
	RunID        string
	ApprovalID   string
	Approved     bool
	Confirmation string
}

// Approve sends an already-signed app-approval+jwt command.
func (c *Client) Approve(ctx context.Context, signedApproval string, req ApproveRequest) (*runtimev1.ApproveResponse, error) {
	if signedApproval == "" {
		return nil, errRequest
	}
	res, err := c.runs.Approve(ctx, connect.NewRequest(&runtimev1.ApproveRequest{
		RunId:        req.RunID,
		ApprovalId:   req.ApprovalID,
		Approved:     req.Approved,
		Confirmation: req.Confirmation,
		AppApproval:  signedApproval,
	}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// ApproveWithSigner signs approval with signer and sends the matching
// Approve request.
func (c *Client) ApproveWithSigner(ctx context.Context, signer *core.Signer, approval core.Approval) (*runtimev1.ApproveResponse, error) {
	var approved bool
	switch approval.Decision {
	case "approve":
		approved = true
	case "reject":
		approved = false
	default:
		return nil, errRequest
	}
	raw, err := signObject(signer, core.TypApproval, approval)
	if err != nil {
		return nil, err
	}
	return c.Approve(ctx, raw, ApproveRequest{
		RunID:        approval.Run,
		ApprovalID:   approval.Approval,
		Approved:     approved,
		Confirmation: approval.Confirmation,
	})
}

// ApplyAppControl sends an already-signed app-control+jwt command.
func (c *Client) ApplyAppControl(ctx context.Context, signedCommand string) (*runtimev1.ApplyAppControlResponse, error) {
	if signedCommand == "" {
		return nil, errRequest
	}
	res, err := c.control.ApplyAppControl(ctx, connect.NewRequest(&runtimev1.ApplyAppControlRequest{Command: signedCommand}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// ApplyAppControlWithSigner signs control with signer and applies it.
func (c *Client) ApplyAppControlWithSigner(ctx context.Context, signer *core.Signer, control core.Control) (*runtimev1.ApplyAppControlResponse, error) {
	raw, err := signObject(signer, core.TypControl, control)
	if err != nil {
		return nil, err
	}
	return c.ApplyAppControl(ctx, raw)
}

// WatchRun opens the run's event stream with an already-signed app-watch+jwt.
func (c *Client) WatchRun(ctx context.Context, watchToken string, runID string, afterSeq uint64) (*connect.ServerStreamForClient[runtimev1.RunEvent], error) {
	if watchToken == "" || runID == "" {
		return nil, errRequest
	}
	creq := connect.NewRequest(&runtimev1.WatchRunRequest{RunId: runID, AfterSeq: afterSeq})
	creq.Header().Set("Authorization", "Bearer "+watchToken)
	return c.runs.WatchRun(ctx, creq)
}

// WatchRunWithSigner signs watch (an app-watch+jwt) with signer and opens the
// stream for watch.Run.
func (c *Client) WatchRunWithSigner(ctx context.Context, signer *core.Signer, watch core.WatchToken, afterSeq uint64) (*connect.ServerStreamForClient[runtimev1.RunEvent], error) {
	raw, err := signObject(signer, core.TypWatch, watch)
	if err != nil {
		return nil, err
	}
	return c.WatchRun(ctx, raw, watch.Run, afterSeq)
}

// RunStatus is the content-free answer of GetRunStatus (contract §17).
type RunStatus struct {
	State     string
	HeldUntil *time.Time
}

// GetRunStatus asks the runtime for a run's state. The contract's proto has
// not yet generated this R3 method, so the client speaks the Connect unary
// JSON protocol directly at the contract's RunService procedure. It is
// authenticated by mTLS alone and returns no content.
func (c *Client) GetRunStatus(ctx context.Context, runID string) (*RunStatus, error) {
	if runID == "" {
		return nil, errRequest
	}
	body, err := json.Marshal(struct {
		RunID string `json:"runId"`
	}{RunID: runID})
	if err != nil {
		return nil, errRunStatus
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+getRunStatusOp, bytes.NewReader(body))
	if err != nil {
		return nil, errRunStatus
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	res, err := c.http.Do(req)
	if err != nil {
		return nil, errRunStatus
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, errRunStatus
	}
	if res.StatusCode != http.StatusOK {
		return nil, connectError(data)
	}
	var out struct {
		State          string `json:"state"`
		HeldUntil      string `json:"heldUntil"`
		HeldUntilSnake string `json:"held_until"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, errRunStatus
	}
	status := &RunStatus{State: out.State}
	held := out.HeldUntil
	if held == "" {
		held = out.HeldUntilSnake
	}
	if held != "" {
		t, err := time.Parse(time.RFC3339Nano, held)
		if err != nil {
			return nil, errRunStatus
		}
		status.HeldUntil = &t
	}
	return status, nil
}

func connectError(data []byte) error {
	var wire struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return errors.New("client: request failed")
	}
	code := connect.CodeUnknown
	if wire.Code != "" {
		_ = code.UnmarshalText([]byte(wire.Code))
	}
	msg := wire.Message
	if msg == "" {
		msg = "request failed"
	}
	return connect.NewError(code, errors.New(msg))
}
