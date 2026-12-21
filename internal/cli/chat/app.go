package chat

// This file is the chat's client layer: every call the chat makes as the dev
// app, and nothing about the terminal. The REPL in chat.go (the UI layer)
// reaches the gateway only through the App interface, so a different UI can
// replace the REPL without touching an SDK call.
//
// It is the reference for an app built on the Go SDK (sdk/go): gateway calls go
// through sdk/go/client, digests and action hashes come from sdk/go/core, and
// every signed object comes from the app's signer. Here the signer is the dev
// issuer, which holds the dev app's key and signs with sdk/go/core; an app
// that holds its own key calls the SDK's *WithSigner methods instead.
//
// An app thread's exports leave the runtime only through the message's output
// grant: the runtime age-encrypts each file to the grant's recipient and posts
// it to the app's storage. There is no runtime call that returns an export.
// The app fetches it from its own storage (here the dev issuer presigns a GET
// for the key the run reported) and decrypts it with its own age identity.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/laenenai/agent-runtime/sdk/go/client"
	threadsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/threads/v1"
	runtimev1 "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/v1"
)

// Clients are the gateway clients the chat calls.
type Clients struct {
	// App is the Go SDK client. Every gateway call goes through it:
	// CreateThread, ListModels, SendMessage, WatchRun, Approve and
	// ApplyAppControl.
	App *client.Client
}

// EventStream is one run's event stream as WatchRun returns it.
type EventStream interface {
	Receive() bool
	Msg() *runtimev1.RunEvent
	Err() error
	Close() error
}

// Started names the run a message started: its id and the jti of the message
// token (the mjti), by which approvals and cancels name the run.
type Started struct {
	RunID string
	MJTI  string
}

// Answer is one person's decision on a pending approval.
type Answer struct {
	Thread       string
	MJTI         string
	Run          string
	Approval     string
	ActionHash   string
	Approved     bool
	Confirmation string
}

// App is every call the chat makes as the dev app. Each method fetches the
// signed object it needs fresh, because the gateway records every jti and
// refuses a replay. Errors never carry a token, a link or a key.
type App interface {
	// CreateThread registers thread with the runtime from a signed settings
	// document and returns the settings version its messages must name.
	CreateThread(ctx context.Context, thread string) (uint64, error)
	// ListModels returns the deployment's model catalog.
	ListModels(ctx context.Context) (*threadsv1.ListModelsResponse, error)
	// OutputGrant returns a presigned POST grant for one message's exports
	// and the age identity that opens them. Both are credentials.
	OutputGrant(ctx context.Context, thread string) (*threadsv1.OutputGrant, string, error)
	// UploadInput stores one file in the app's storage and returns the
	// presigned link the runtime fetches.
	UploadInput(ctx context.Context, name string, body io.Reader) (*runtimev1.InputFile, error)
	// SendMessage starts a run with a message token for exactly req.
	SendMessage(ctx context.Context, settingsVersion uint64, req client.SendMessageRequest) (Started, error)
	// WatchRun opens a run's event stream with a watch token.
	WatchRun(ctx context.Context, runID string) (EventStream, error)
	// Approve sends one signed approval command.
	Approve(ctx context.Context, a Answer) error
	// Control applies one signed thread control: cancel_run (with the run's
	// mjti) or end_thread.
	Control(ctx context.Context, thread, action, mjti string) (runtimev1.ApplyAppControlResponse_Result, error)
	// FetchExport opens one export the runtime delivered to the app's
	// storage through an output grant for thread: key is the object key the
	// run reported. The body is what the storage holds, age ciphertext when
	// the grant named a recipient.
	FetchExport(ctx context.Context, thread, key string) (io.ReadCloser, error)
}

// devApp is App for the dev stack: the dev issuer signs, the SDK sends.
type devApp struct {
	issuer              string
	tenant, user, space string
	api                 *client.Client
	// http asks the issuer for signed objects. It is bounded, so a dead
	// issuer cannot hold a turn open.
	http *http.Client
}

// NewDevApp returns the App the chat uses against the dev stack: cfg names
// the dev issuer and the identity its objects carry, clients the gateway.
func NewDevApp(cfg Config, clients Clients) (App, error) {
	if clients.App == nil {
		return nil, errors.New("chat: missing API client")
	}
	return &devApp{
		issuer: cfg.Issuer,
		tenant: cfg.Tenant,
		user:   cfg.User,
		space:  cfg.Space,
		api:    clients.App,
		http:   &http.Client{Timeout: 10 * time.Second},
	}, nil
}

// settingsRequest asks the dev issuer for the settings document CreateThread
// verifies. The owner is the person the thread belongs to.
type settingsRequest struct {
	Thread          string `json:"thread"`
	Tenant          string `json:"tenant"`
	Space           string `json:"space"`
	Owner           string `json:"owner"`
	SettingsVersion uint64 `json:"settings_version,omitempty"`
}

// settingsResponse is the dev issuer's answer: the compact JWS and the version
// the thread's message tokens must name.
type settingsResponse struct {
	Settings        string `json:"settings"`
	SettingsVersion uint64 `json:"settings_version"`
}

// tokenResponse is what the issuer answers with for every signed object. JTI
// is the object's jti; for a message token it is the run's mjti.
type tokenResponse struct {
	Token     string `json:"token"`
	JTI       string `json:"jti"`
	ExpiresIn int    `json:"expires_in"`
}

// messageRequest is the body of POST /message: the thread context and the
// request digests the token must name (client.SendMessageRequest.Digests).
type messageRequest struct {
	User            string `json:"user"`
	Tenant          string `json:"tenant"`
	Space           string `json:"space"`
	Thread          string `json:"thread"`
	SettingsVersion uint64 `json:"settings_version"`
	Inputs          string `json:"inputs,omitempty"`
	Messages        string `json:"messages"`
	Outputs         string `json:"outputs,omitempty"`
}

// watchRequest is the body of POST /watch: one run in one tenant.
type watchRequest struct {
	Tenant string `json:"tenant"`
	Run    string `json:"run"`
}

// approvalCommandRequest is the body of POST /approval, the claims of one
// app-signed approval command (README §9).
type approvalCommandRequest struct {
	Tenant       string `json:"tenant"`
	Thread       string `json:"thread"`
	MJTI         string `json:"mjti"`
	Run          string `json:"run"`
	Approval     string `json:"approval"`
	ActionHash   string `json:"action_hash"`
	Approver     string `json:"approver"`
	Decision     string `json:"decision"`
	Confirmation string `json:"confirmation"`
}

// controlRequest is the body of POST /control: cancel_run (with the run's
// mjti) or end_thread on one thread.
type controlRequest struct {
	Tenant string `json:"tenant"`
	Action string `json:"action"`
	Thread string `json:"thread"`
	MJTI   string `json:"mjti,omitempty"`
}

// grantResponse is the dev issuer's answer to POST /grant: the signed fields
// the next message carries, and the age identity that opens what the runtime
// writes. Both are credentials and are never printed.
type grantResponse struct {
	URL       string            `json:"url"`
	Fields    map[string]string `json:"fields"`
	MaxBytes  int64             `json:"max_bytes"`
	Expires   time.Time         `json:"expires"`
	Recipient string            `json:"recipient"`
	Identity  string            `json:"identity"`
}

// CreateThread asks the issuer for the thread's settings and registers the
// thread with the runtime, the way App does before its first message. The raw
// App thread id never enters a log or an error.
func (a *devApp) CreateThread(ctx context.Context, thread string) (uint64, error) {
	var settings settingsResponse
	if err := a.post(ctx, "/settings", settingsRequest{
		Thread:          thread,
		Tenant:          a.tenant,
		Space:           a.space,
		Owner:           a.user,
		SettingsVersion: 1,
	}, &settings, "settings"); err != nil {
		return 0, err
	}
	if settings.Settings == "" {
		return 0, errors.New("chat: the issuer returned no settings document")
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := a.api.CreateThread(cctx, settings.Settings)
	if err != nil {
		return 0, err
	}
	version := res.GetSettingsVersion()
	if version == 0 {
		version = settings.SettingsVersion
	}
	if version == 0 {
		return 0, errors.New("chat: the API returned no settings version")
	}
	return version, nil
}

// ListModels asks for the deployment's model catalog. It carries no signed
// object: the gateway authenticates the app by its pinned client certificate,
// and allows a loopback call without one only in development, for an issuer
// without a pin (README §2.11).
func (a *devApp) ListModels(ctx context.Context) (*threadsv1.ListModelsResponse, error) {
	return a.api.ListModels(ctx)
}

// OutputGrant asks the dev issuer for this message's output grant, with its
// fields in name order and a whole-second expiry, the form the outputs digest
// covers. A failure is reported by class only: the response carries the
// signed fields, and those are bearer secrets.
func (a *devApp) OutputGrant(ctx context.Context, thread string) (*threadsv1.OutputGrant, string, error) {
	var out grantResponse
	if err := a.post(ctx, "/grant", struct {
		Thread string `json:"thread"`
	}{Thread: thread}, &out, "an output grant"); err != nil {
		return nil, "", err
	}
	if out.URL == "" || out.Fields["key"] == "" || out.MaxBytes <= 0 || out.Recipient == "" {
		return nil, "", errors.New("chat: the issuer returned an incomplete output grant")
	}
	names := make([]string, 0, len(out.Fields))
	for name := range out.Fields {
		names = append(names, name)
	}
	slices.Sort(names)
	fields := make([]*threadsv1.FormField, 0, len(names))
	for _, name := range names {
		fields = append(fields, &threadsv1.FormField{Name: name, Value: out.Fields[name]})
	}
	return &threadsv1.OutputGrant{
		Url:       out.URL,
		Fields:    fields,
		MaxBytes:  out.MaxBytes,
		Expires:   timestamppb.New(time.Unix(out.Expires.Unix(), 0).UTC()),
		Recipient: out.Recipient,
	}, out.Identity, nil
}

// UploadInput posts one file to the dev issuer's POST /input. Errors name the
// issuer and the status only; the answer carries a bearer link.
func (a *devApp) UploadInput(ctx context.Context, name string, body io.Reader) (*runtimev1.InputFile, error) {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost,
		strings.TrimRight(a.issuer, "/")+"/input?name="+url.QueryEscape(name), body)
	if err != nil {
		return nil, errors.New("chat: build the input upload")
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	// The shared client's 10 s limit suits a token request; an upload of up to
	// 100 MiB is bounded by cctx instead.
	hc := *a.http
	hc.Timeout = 0
	res, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("chat: upload %s to the issuer at %s: %w", name, a.issuer, err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("chat: the issuer at %s refused %s (%d)", a.issuer, name, res.StatusCode)
	}
	var got struct {
		Name   string `json:"name"`
		URL    string `json:"url"`
		SHA256 string `json:"sha256"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&got); err != nil {
		return nil, errors.New("chat: the issuer's input answer is not JSON")
	}
	if got.URL == "" {
		return nil, errors.New("chat: the issuer returned no input link")
	}
	return &runtimev1.InputFile{Name: name, Url: got.URL, Sha256: got.SHA256, Level: "public"}, nil
}

// SendMessage computes req's digests with the SDK, asks the issuer for a
// message token naming them and starts the run with it. A message token names
// the run's input manifest, so it is fetched after the request's files are
// known and can be spent only once.
func (a *devApp) SendMessage(ctx context.Context, settingsVersion uint64, req client.SendMessageRequest) (Started, error) {
	digests, err := req.Digests()
	if err != nil {
		return Started{}, fmt.Errorf("chat: %w", err)
	}
	signed, err := a.sign(ctx, "/message", messageRequest{
		User:            a.user,
		Tenant:          a.tenant,
		Space:           a.space,
		Thread:          req.ThreadID,
		SettingsVersion: settingsVersion,
		Inputs:          digests.Inputs,
		Messages:        digests.Messages,
		Outputs:         digests.Outputs,
	}, "a message token")
	if err != nil {
		return Started{}, err
	}
	res, err := a.api.SendMessageWithToken(ctx, signed.Token, req)
	if err != nil {
		return Started{}, err
	}
	return Started{RunID: res.GetRunId(), MJTI: signed.JTI}, nil
}

// WatchRun opens runID's stream with a fresh app watch token (README §2.2).
// Each token opens one stream: the gateway records its jti.
func (a *devApp) WatchRun(ctx context.Context, runID string) (EventStream, error) {
	signed, err := a.sign(ctx, "/watch", watchRequest{Tenant: a.tenant, Run: runID}, "a watch token")
	if err != nil {
		return nil, err
	}
	return a.api.WatchRun(ctx, signed.Token, runID, 0)
}

// Approve delivers one answer as an app-signed approval command (README §9).
// The request's run, approval, decision and confirmation repeat the
// command's, as the gateway requires.
func (a *devApp) Approve(ctx context.Context, ans Answer) error {
	decision := "reject"
	if ans.Approved {
		decision = "approve"
	}
	signed, err := a.sign(ctx, "/approval", approvalCommandRequest{
		Tenant:       a.tenant,
		Thread:       ans.Thread,
		MJTI:         ans.MJTI,
		Run:          ans.Run,
		Approval:     ans.Approval,
		ActionHash:   ans.ActionHash,
		Approver:     a.user,
		Decision:     decision,
		Confirmation: ans.Confirmation,
	}, "an approval command")
	if err != nil {
		return err
	}
	_, err = a.api.Approve(ctx, signed.Token, client.ApproveRequest{
		RunID:        ans.Run,
		ApprovalID:   ans.Approval,
		Approved:     ans.Approved,
		Confirmation: ans.Confirmation,
	})
	return err
}

// Control sends one app-signed thread control command (README §10, §10a).
func (a *devApp) Control(ctx context.Context, thread, action, mjti string) (runtimev1.ApplyAppControlResponse_Result, error) {
	signed, err := a.sign(ctx, "/control", controlRequest{
		Tenant: a.tenant,
		Action: action,
		Thread: thread,
		MJTI:   mjti,
	}, "a control command")
	if err != nil {
		return runtimev1.ApplyAppControlResponse_RESULT_UNSPECIFIED, err
	}
	res, err := a.api.ApplyAppControl(ctx, signed.Token)
	if err != nil {
		return runtimev1.ApplyAppControlResponse_RESULT_UNSPECIFIED, err
	}
	return res.GetResult(), nil
}

// exportRequest is the body of POST /export: one key a run reported for an
// export delivered through a grant for thread.
type exportRequest struct {
	Thread string `json:"thread"`
	Key    string `json:"key"`
}

// FetchExport asks the dev issuer, standing in for App's backend, for a
// presigned GET link to one export in the dev app's storage and opens it. The
// link is a bearer credential: it reaches one request and no error.
func (a *devApp) FetchExport(ctx context.Context, thread, key string) (io.ReadCloser, error) {
	var link struct {
		URL string `json:"url"`
	}
	if err := a.post(ctx, "/export", exportRequest{Thread: thread, Key: key}, &link, "an export link"); err != nil {
		return nil, err
	}
	if link.URL == "" {
		return nil, errors.New("chat: the issuer returned no export link")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link.URL, nil)
	if err != nil {
		return nil, errors.New("chat: the export link is not a URL")
	}
	// The shared client's 10 s limit suits a token request; a download is
	// bounded by ctx. A redirect is not followed: the link names the object.
	hc := *a.http
	hc.Timeout = 0
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := hc.Do(req)
	if err != nil {
		// Not wrapped: *url.Error carries the presigned URL.
		return nil, errors.New("chat: the app's storage is unreachable")
	}
	if res.StatusCode != http.StatusOK {
		_ = res.Body.Close()
		return nil, fmt.Errorf("chat: the app's storage answered %d for the export", res.StatusCode)
	}
	return res.Body, nil
}

// sign asks the dev issuer to sign one object. what names the object in an
// error. The answer is a credential: it goes into one request and nowhere
// else, not the terminal and not an error.
func (a *devApp) sign(ctx context.Context, path string, body any, what string) (tokenResponse, error) {
	var out tokenResponse
	if err := a.post(ctx, path, body, &out, what); err != nil {
		return tokenResponse{}, err
	}
	if out.Token == "" {
		return tokenResponse{}, fmt.Errorf("chat: the issuer's answer for %s holds no token", what)
	}
	return out, nil
}

// post sends one JSON request to the dev issuer and decodes its answer into
// out. An error names the issuer and the status only, never the answer.
func (a *devApp) post(ctx context.Context, path string, body, out any, what string) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("chat: encode the request for %s", what)
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost,
		strings.TrimRight(a.issuer, "/")+path, bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("chat: build the request for %s", what)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := a.http.Do(req)
	if err != nil {
		return fmt.Errorf("chat: ask the issuer at %s for %s: %w", a.issuer, what, err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("chat: the issuer at %s refused to sign %s (%d)", a.issuer, what, res.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(out); err != nil {
		return fmt.Errorf("chat: the issuer's answer for %s is not JSON", what)
	}
	return nil
}
