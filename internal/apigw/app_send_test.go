package apigw_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	threadsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1/v1connect"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	v1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/toolauth"
)

const (
	appSendIssuer     = "https://app.example"
	appSendDeployment = "agent-runtime:test"
)

// appSender answers the two Thread handlers the App SendMessage path calls: it
// serves the stored settings and records the SendInput a started run receives.
type appSender struct {
	mu           sync.Mutex
	settings     appauth.Settings
	capabilities map[appauth.Capability]appauth.Endpoint
	settingsErr  error
	sendErr      error
	last         agent.SendInput
	sent         bool
	sends        int
	settingsHit  int
	settingsKey  string
	sendKey      string
	puts         []appauth.Settings
	putKey       string
}

func (s *appSender) Call(_ context.Context, service, key, handler string, in, out any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch out := out.(type) {
	case *appauth.Settings:
		s.settingsHit++
		s.settingsKey = key
		if s.settingsErr != nil {
			return s.settingsErr
		}
		*out = s.settings
		return nil
	case *map[appauth.Capability]appauth.Endpoint:
		*out = s.capabilities
		return nil
	case *agent.PutResult:
		// PutSettings goes through the signed gate (R3 Task 16d).
		put, ok := in.(agent.GatePutSettingsInput)
		if !ok || service != agent.ThreadGateServiceName || key != "" {
			return errors.New("apigw_test: unexpected PutSettings call")
		}
		s.putKey = put.ThreadKey
		s.puts = append(s.puts, put.Settings)
		*out = agent.PutResult{Version: put.Settings.Version}
		return nil
	case *agent.SendOutput:
		// Send goes through the signed gate (R3 Task 16d).
		sent, ok := in.(agent.GateSendInput)
		if !ok || service != agent.ThreadGateServiceName || key != "" {
			return errors.New("apigw_test: unexpected Send call")
		}
		if s.sendErr != nil {
			return s.sendErr
		}
		s.sendKey = sent.ThreadKey
		s.last = sent.Send
		s.sent = true
		s.sends++
		*out = agent.SendOutput{RunID: "r1"}
		return nil
	default:
		return fmt.Errorf("apigw_test: unexpected handler %q output %T", handler, out)
	}
}

func (s *appSender) ResolveAwakeable(context.Context, string, any) error { return nil }

func (s *appSender) sentInput() agent.SendInput {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

func (s *appSender) started() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sent
}

func (s *appSender) sendCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sends
}

func (s *appSender) settingsCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settingsHit
}

func (s *appSender) stored() ([]appauth.Settings, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]appauth.Settings(nil), s.puts...), s.putKey
}

func (s *appSender) keyOfSend() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sendKey
}

// appSendFixture is one gateway with a fake App, a runtime signer, the issuer
// registry that trusts the fake, and a client for App's settings RPC.
type appSendFixture struct {
	t       *testing.T
	app     *appfake.App
	sender  *appSender
	clients clients
	js      jetstream.JetStream
}

func newAppSendFixture(t *testing.T, js jetstream.JetStream, stored appauth.Settings) *appSendFixture {
	t.Helper()
	return newAppSendFixtureWithContext(t, js, stored, true)
}

// newAppSendFixtureWithContext builds the fixture with the context capability
// present or absent in the issuer entry.
func newAppSendFixtureWithContext(t *testing.T, js jetstream.JetStream, stored appauth.Settings, contextCap bool) *appSendFixture {
	t.Helper()
	return newAppSendFixtureWithCapabilities(t, js, stored, contextCap, false, nil)
}

// newAppSendFixtureWithCapabilities builds the fixture with context and files
// capabilities present or absent in the issuer entry and the thread's snapshot.
func newAppSendFixtureWithCapabilities(
	t *testing.T,
	js jetstream.JetStream,
	stored appauth.Settings,
	contextCap, filesCap bool,
	configure func(*apigw.Config),
) *appSendFixture {
	t.Helper()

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

	app := appfake.Start(t, appfake.Options{
		Iss:            appSendIssuer,
		DeploymentID:   appSendDeployment,
		RuntimeJWKSURL: jwks.URL,
	})
	if stored.Thread != "" {
		app.SetSettings(stored.Thread, app.SignSettings(stored))
	}

	path := filepath.Join(t.TempDir(), "issuers.yaml")
	doc := fmt.Sprintf("deployment_id: %s\nissuers:\n  - iss: %s\n    name: app\n    jwks_url: %s\n    dev: true\n",
		appSendDeployment, appSendIssuer, app.JWKSURL())
	caps := make(map[appauth.Capability]appauth.Endpoint)
	if contextCap {
		caps[appauth.CapContext] = appauth.Endpoint{URL: app.Endpoint(), Audience: "kin-skills"}
	}
	if filesCap {
		caps[appauth.CapFiles] = appauth.Endpoint{URL: app.Endpoint(), Audience: "kin-files"}
	}
	if len(caps) > 0 {
		doc += "    capabilities:\n"
		for _, name := range []appauth.Capability{appauth.CapContext, appauth.CapFiles} {
			ep, ok := caps[name]
			if !ok {
				continue
			}
			doc += fmt.Sprintf("      %s:\n        endpoint: %s\n        audience: %s\n", name, ep.URL, ep.Audience)
		}
	}
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuer file: %v", err)
	}
	registry, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("load issuers: %v", err)
	}

	sender := &appSender{settings: stored, capabilities: caps}
	cfg := apigw.Config{
		DevAuth:      true,
		App:          registry,
		DeploymentID: appSendDeployment,
		AppSigner:    signer,
	}
	if configure != nil {
		configure(&cfg)
	}
	c := newClients(t, cfg, js, sender)
	return &appSendFixture{t: t, app: app, sender: sender, clients: c, js: js}
}

// messageDigestInput maps wire messages onto the messages digest input shape.
// Every field is included, including empty values and labels as sent.
func messageDigestInput(messages []*v1.Message) []appauth.DigestMessage {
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

// messagesDigestOf computes the messages digest of a request's messages.
func messagesDigestOf(t *testing.T, messages []*v1.Message) string {
	t.Helper()
	digest, err := appauth.MessagesDigest(messageDigestInput(messages))
	if err != nil {
		t.Fatalf("MessagesDigest: %v", err)
	}
	return digest
}

// message signs a message token for the fixture's issuer and deployment with
// the digest of msgs.
func (f *appSendFixture) message(thread, tenant string, version uint64, inputs string, msgs ...*v1.Message) string {
	f.t.Helper()
	return f.messageWithDigest(thread, tenant, version, inputs, messagesDigestOf(f.t, msgs))
}

// messageWithDigest signs a message token carrying an explicit messages digest.
func (f *appSendFixture) messageWithDigest(thread, tenant string, version uint64, inputs, digest string) string {
	return f.messageWithDigests(thread, tenant, version, inputs, digest, "")
}

// messageWithDigests signs a message token carrying explicit messages and
// outputs digests.
func (f *appSendFixture) messageWithDigests(thread, tenant string, version uint64, inputs, messagesDigest, outputsDigest string) string {
	now := time.Now()
	return f.app.SignMessage(appauth.MessageToken{
		Iss:             appSendIssuer,
		Sub:             "u1",
		Tenant:          tenant,
		Thread:          thread,
		SettingsVersion: version,
		Inputs:          inputs,
		Messages:        messagesDigest,
		Outputs:         outputsDigest,
		JTI:             fmt.Sprintf("j%d", now.UnixNano()),
		IAT:             now.Unix(),
		EXP:             now.Unix() + 900,
	})
}

// messageClaimsWithoutMessages builds the claims of a valid message token minus
// the messages member, for the required-claim test.
func messageClaimsWithoutMessages(thread, tenant string, version uint64) map[string]any {
	now := time.Now()
	return map[string]any{
		"iss":              appSendIssuer,
		"aud":              appSendDeployment,
		"sub":              "u1",
		"tenant":           tenant,
		"thread":           thread,
		"settings_version": version,
		"jti":              fmt.Sprintf("j%d", now.UnixNano()),
		"iat":              now.Unix(),
		"exp":              now.Unix() + 900,
	}
}

// storedSettings is a valid document a thread holds before a message arrives.
func storedSettings(tenant, thread string, version uint64, ceiling labels.Label) appauth.Settings {
	return appauth.Settings{
		Iss:     appSendIssuer,
		Aud:     appSendDeployment,
		Thread:  thread,
		Tenant:  tenant,
		Space:   "sp1",
		Owner:   "o1",
		IAT:     time.Now().Unix(),
		Version: version,
		Ceiling: ceiling,
		Limits: appauth.Limits{
			ModelCalls:         10,
			Seconds:            60,
			MaxApprovalsPerRun: 1,
			MaxRunSeconds:      120,
		},
		ApprovalWaitSeconds: 10,
		ApprovalHoldSeconds: 600,
		ModelPolicy: appauth.ModelPolicy{
			AllowedClasses: []string{"MODEL_CLASS_PUBLIC", "MODEL_CLASS_LOCAL"},
		},
	}
}

// devInput builds one dev file and the manifest entry the message token commits
// to for it.
func devInput(t *testing.T, name, content, level string, compartments []string) (*v1.DevFile, appauth.InputEntry) {
	t.Helper()
	sum := sha256.Sum256([]byte(content))
	file := &v1.DevFile{Name: name, Content: []byte(content), Level: level, Compartments: compartments}
	label, err := labels.Parse(level, compartments)
	if err != nil {
		t.Fatalf("test label: %v", err)
	}
	return file, appauth.InputEntry{Set: "dev", Name: name, SHA256: hex.EncodeToString(sum[:]), Label: label}
}

func inputsDigest(t *testing.T, entries ...appauth.InputEntry) string {
	t.Helper()
	digest, err := appauth.InputsDigest(entries)
	if err != nil {
		t.Fatalf("InputsDigest: %v", err)
	}
	return digest
}

func appSendRequest(token string, req *v1.SendMessageRequest) *connect.Request[v1.SendMessageRequest] {
	out := connect.NewRequest(req)
	out.Header().Set("Authorization", "Bearer "+token)
	return out
}

func appThreadRequest(token string, req *threadsv1.SendMessageRequest) *connect.Request[threadsv1.SendMessageRequest] {
	out := connect.NewRequest(req)
	out.Header().Set("Authorization", "Bearer "+token)
	return out
}

func appTestContext(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	return context.WithTimeout(context.Background(), 10*time.Second)
}

// TestLegacyTokenCannotReachAppThread proves a run token naming a derived App
// thread id (`at_...`) cannot reach that thread through any legacy path. The
// answer is one fixed PermissionDenied and no Restate call.
func TestLegacyTokenCannotReachAppThread(t *testing.T) {
	t.Parallel()
	fs := &fakeSender{runID: "r1"}
	c := newClients(t, apigw.Config{DevAuth: true}, nil, fs)
	ctx, cancel := appTestContext(t)
	defer cancel()

	const refusal = "the thread id is not available to this caller"
	threadID := "at_" + strings.Repeat("0", 61)
	check := func(name string, err error) {
		t.Helper()
		if code := connect.CodeOf(err); code != connect.CodePermissionDenied {
			t.Fatalf("%s code = %v, want PermissionDenied (err: %v)", name, code, err)
		}
		if !strings.Contains(err.Error(), refusal) {
			t.Fatalf("%s error = %q, want the fixed refusal %q", name, err, refusal)
		}
	}

	_, err := c.threads.SendMessage(ctx, withBearer(connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: threadID,
		Messages: userMessages("hi"),
	}), tokenFor(t, "t1", threadID)))
	check("SendMessage", err)

	_, err = c.threads.EndThread(ctx, withBearer(connect.NewRequest(&v1.EndThreadRequest{
		ThreadId: threadID,
	}), tokenFor(t, "t1", threadID)))
	check("EndThread", err)

	stream, err := c.threads.GetArtifact(ctx, withBearer(connect.NewRequest(&v1.GetArtifactRequest{
		ThreadId: threadID,
		Path:     "export.txt",
	}), tokenFor(t, "t1", threadID)))
	if err == nil {
		for stream.Receive() {
		}
		err = stream.Err()
	}
	check("GetArtifact", err)
	if !strings.Contains(err.Error(), "output_grant") {
		t.Fatalf("GetArtifact error = %q, want it to point at the output grant", err)
	}

	if got := fs.snapshot(); got.service != "" {
		t.Fatalf("a legacy path reached %s/%s/%s", got.service, got.key, got.handler)
	}
}

// TestAppSendRequiresPinnedClientCert proves both SendMessage entry points carry
// the TLS peer into the shared pin check. A missing or wrong certificate cannot
// start a run with an otherwise valid message token.
func TestAppSendRequiresPinnedClientCert(t *testing.T) {
	app := appfake.Start(t, appfake.Options{Iss: appSendIssuer, DeploymentID: appSendDeployment})
	cert, pin := listModelsClientCert(t, "app-a")
	otherCert, _ := listModelsClientCert(t, "app-b")
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	doc := fmt.Sprintf("deployment_id: %s\nissuers:\n  - iss: %s\n    name: app\n    jwks_url: %s\n    client_cert_sha256: %q\n    dev: true\n",
		appSendDeployment, appSendIssuer, app.JWKSURL(), pin)
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuer file: %v", err)
	}
	registry, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("load issuers: %v", err)
	}
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "public"})
	sender := &appSender{settings: stored, capabilities: map[appauth.Capability]appauth.Endpoint{}}
	srv := httptest.NewUnstartedServer(apigw.New(apigw.Config{
		DevAuth:      true,
		App:          registry,
		DeploymentID: appSendDeployment,
		Replay:       authn.NewMemoryReplayCache(),
	}, nil, sender))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	fixture := &appSendFixture{t: t, app: app, sender: sender}

	for _, tc := range []struct {
		name string
		send func(context.Context, *http.Client, string) error
	}{
		{
			name: "legacy ThreadService",
			send: func(ctx context.Context, client *http.Client, token string) error {
				_, err := v1connect.NewThreadServiceClient(client, srv.URL).SendMessage(ctx,
					appSendRequest(token, &v1.SendMessageRequest{ThreadId: "s1", Messages: userMessages("hi")}))
				return err
			},
		},
		{
			name: "app threads.v1 ThreadService",
			send: func(ctx context.Context, client *http.Client, token string) error {
				_, err := threadsv1connect.NewThreadServiceClient(client, srv.URL).SendMessage(ctx,
					appThreadRequest(token, &threadsv1.SendMessageRequest{ThreadId: "s1", Messages: userMessages("hi")}))
				return err
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := appTestContext(t)
			defer cancel()
			before := sender.sendCount()
			if err := tc.send(ctx, clientWithCert(t, srv, cert),
				fixture.message("s1", "t1", 1, "", userMessages("hi")...)); err != nil {
				t.Fatalf("SendMessage with pinned certificate: %v", err)
			}
			for _, refusal := range []struct {
				name   string
				client *http.Client
			}{
				{name: "missing certificate", client: srv.Client()},
				{name: "wrong certificate", client: clientWithCert(t, srv, otherCert)},
			} {
				t.Run(refusal.name, func(t *testing.T) {
					err := tc.send(ctx, refusal.client, fixture.message("s1", "t1", 1, "", userMessages("hi")...))
					if connect.CodeOf(err) != connect.CodeUnauthenticated {
						t.Fatalf("code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
					}
				})
			}
			if got := sender.sendCount(); got != before+1 {
				t.Fatalf("started runs = %d, want exactly the pinned request (%d)", got-before, 1)
			}
		})
	}
}

// TestAppSendHappy proves a verified message starts the run on a App thread with
// the input label joined into the start label.
func TestAppSendHappy(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	stored := storedSettings("t1", "s1", 1,
		labels.Label{Level: "confidential", Compartments: []string{"hr"}})
	f := newAppSendFixture(t, js, stored)

	dev, first := devInput(t, "brief.txt", "brief", "internal", nil)
	dev2, second := devInput(t, "salaries.txt", "salaries", "confidential", []string{"hr"})
	token := f.message("s1", "t1", 1, inputsDigest(t, first, second), userMessages("summarise")...)
	ctx, cancel := appTestContext(t)
	defer cancel()

	res, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "summarise"}},
		DevFiles: []*v1.DevFile{dev, dev2},
	}))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if got := res.Msg.GetRunId(); got != "r1" {
		t.Fatalf("run id = %q, want r1", got)
	}

	sent := f.sender.sentInput()
	if sent.StartedSettings.Iss != appSendIssuer || sent.StartedSettings.Thread != "s1" {
		t.Errorf("the run did not carry the thread's settings: %+v", sent.StartedSettings)
	}
	if want := (labels.Label{Level: "confidential", Compartments: []string{"hr"}}); !reflect.DeepEqual(sent.StartLabel, want) {
		t.Errorf("start label = %#v, want %#v", sent.StartLabel, want)
	}
	if len(sent.Files) != 2 {
		t.Errorf("files = %d, want 2", len(sent.Files))
	}
	if sent.Space != "sp1" {
		t.Errorf("space = %q, want sp1", sent.Space)
	}
	wantKey := agent.ThreadKey(tenancy.KeyFor(appSendIssuer, "t1"), appauth.InternalThreadID(appSendIssuer, "s1"))
	if got := f.sender.keyOfSend(); got != wantKey {
		t.Errorf("thread key = %q, want the derived internal id %q", got, wantKey)
	}
}

// TestAppSendThreadMismatch proves a token for one thread cannot start a run on
// another.
func TestAppSendThreadMismatch(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1,
		labels.Label{Level: "public", Compartments: []string{}})
	f := newAppSendFixture(t, nil, stored)
	ctx, cancel := appTestContext(t)
	defer cancel()

	// A matching message proves the App path itself works; the mismatch below
	// must then add no second send.
	good := f.message("s1", "t1", 1, "", userMessages("hi")...)
	if _, err := f.clients.threads.SendMessage(ctx, appSendRequest(good, &v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
	})); err != nil {
		t.Fatalf("matching SendMessage: %v", err)
	}
	before := f.sender.sendCount()

	token := f.message("s1", "t1", 1, "", userMessages("hi")...)
	_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
		ThreadId: "s2",
		Messages: []*v1.Message{{Id: "m2", Role: "user", Content: "hi"}},
	}))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
	}
	if got := f.sender.sendCount(); got != before {
		t.Errorf("sends = %d, want %d: the mismatch started a run", got, before)
	}
}

// TestAppSendTenantMismatch proves the stored thread's tenant must equal the
// token's tenant.
func TestAppSendTenantMismatch(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t2", "s1", 1,
		labels.Label{Level: "public", Compartments: []string{}})
	f := newAppSendFixture(t, nil, stored)
	token := f.message("s1", "t1", 1, "", userMessages("hi")...)
	ctx, cancel := appTestContext(t)
	defer cancel()

	_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
	}))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
	}
	if f.sender.settingsCalls() == 0 {
		t.Fatal("the App path did not read the thread's settings")
	}
	if f.sender.started() {
		t.Error("the run started for a tenant mismatch")
	}
}

// TestAppSendUnusableTenant proves a tenant the runtime cannot put in a Restate
// key is refused before any key is built.
func TestAppSendUnusableTenant(t *testing.T) {
	t.Parallel()
	tenant := strings.Repeat("t", 65) // valid in a signed object, too long for natsx.
	stored := storedSettings(tenant, "s1", 1,
		labels.Label{Level: "public", Compartments: []string{}})
	f := newAppSendFixture(t, nil, stored)
	token := f.message("s1", tenant, 1, "", userMessages("hi")...)
	ctx, cancel := appTestContext(t)
	defer cancel()

	_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
	}))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
	}
	if f.sender.settingsCalls() != 0 {
		t.Error("the gateway built a thread key from an unusable tenant")
	}
	if f.sender.started() {
		t.Error("the run started for an unusable tenant")
	}
}

// TestAppSendStoredThreadMismatch proves the stored document must bind to the
// same raw thread and issuer the message token names.
func TestAppSendStoredThreadMismatch(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		mutate func(*appauth.Settings)
	}{
		{
			name: "raw thread",
			mutate: func(s *appauth.Settings) {
				s.Thread = "s2"
			},
		},
		{
			name: "issuer",
			mutate: func(s *appauth.Settings) {
				s.Iss = "https://other.example"
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stored := storedSettings("t1", "s1", 1,
				labels.Label{Level: "public", Compartments: []string{}})
			tt.mutate(&stored)
			f := newAppSendFixture(t, nil, stored)
			token := f.message("s1", "t1", 1, "", userMessages("hi")...)
			ctx, cancel := appTestContext(t)
			defer cancel()

			_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
				ThreadId: "s1",
				Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
			}))
			if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
				t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
			}
			if !strings.Contains(err.Error(), "the thread was refused") {
				t.Fatalf("error = %q, want the fixed thread refusal", err)
			}
			if f.sender.started() {
				t.Error("the run started on a misbound stored document")
			}
		})
	}
}

// TestAppSendUnknownThread proves a token for a thread this runtime does not
// hold starts nothing.
func TestAppSendUnknownThread(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1,
		labels.Label{Level: "public", Compartments: []string{}})
	f := newAppSendFixture(t, nil, stored)
	f.sender.settingsErr = errors.New("apigw_test: thread not found")
	token := f.message("s1", "t1", 1, "", userMessages("hi")...)
	ctx, cancel := appTestContext(t)
	defer cancel()

	_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
	}))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
	}
	if f.sender.settingsCalls() == 0 {
		t.Fatal("the App path did not read the thread's settings")
	}
	if f.sender.started() {
		t.Error("the run started for an unknown thread")
	}
}

// TestAppSendInputsMismatch proves the token's input digest and the request's
// manifest must both be present and agree.
func TestAppSendInputsMismatch(t *testing.T) {
	t.Parallel()
	ceiling := labels.Label{Level: "confidential", Compartments: []string{}}
	for _, tt := range []struct {
		name  string
		token func(t *testing.T) string
		req   func(t *testing.T) *v1.SendMessageRequest
	}{
		{
			name: "changed sha256",
			token: func(t *testing.T) string {
				sum := sha256.Sum256([]byte("brief"))
				return inputsDigest(t, appauth.InputEntry{
					Set: "input", Name: "brief.pdf", SHA256: hex.EncodeToString(sum[:]),
					Label: labels.Label{Level: "public", Compartments: []string{}},
				})
			},
			req: func(*testing.T) *v1.SendMessageRequest {
				sum := sha256.Sum256([]byte("different"))
				return &v1.SendMessageRequest{
					ThreadId: "s1",
					Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
					InputFiles: []*v1.InputFile{{
						Name: "brief.pdf", Url: "https://files.example/brief",
						Sha256: hex.EncodeToString(sum[:]), Level: "public",
					}},
				}
			},
		},
		{
			name: "claim without inputs",
			token: func(t *testing.T) string {
				_, one := devInput(t, "brief.txt", "brief", "public", nil)
				return inputsDigest(t, one)
			},
			req: func(*testing.T) *v1.SendMessageRequest {
				return &v1.SendMessageRequest{
					ThreadId: "s1",
					Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
				}
			},
		},
		{
			name:  "inputs without a claim",
			token: func(*testing.T) string { return "" },
			req: func(t *testing.T) *v1.SendMessageRequest {
				file, _ := devInput(t, "brief.txt", "brief", "public", nil)
				return &v1.SendMessageRequest{
					ThreadId: "s1",
					Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
					DevFiles: []*v1.DevFile{file},
				}
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stored := storedSettings("t1", "s1", 1, ceiling)
			f := newAppSendFixture(t, nil, stored)
			token := f.message("s1", "t1", 1, tt.token(t), userMessages("hi")...)
			ctx, cancel := appTestContext(t)
			defer cancel()

			_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, tt.req(t)))
			if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
				t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
			}
			if f.sender.settingsCalls() == 0 {
				t.Fatal("the App path did not read the thread's settings")
			}
			if f.sender.started() {
				t.Error("the run started with mismatched inputs")
			}
		})
	}
}

// TestAppSendAboveCeiling proves a start label the thread's ceiling does not
// cover is refused as failed_precondition.
func TestAppSendAboveCeiling(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1,
		labels.Label{Level: "public", Compartments: []string{}})
	f := newAppSendFixture(t, nil, stored)
	dev, entry := devInput(t, "brief.txt", "brief", "internal", nil)
	token := f.message("s1", "t1", 1, inputsDigest(t, entry), userMessages("hi")...)
	ctx, cancel := appTestContext(t)
	defer cancel()

	_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
		DevFiles: []*v1.DevFile{dev},
	}))
	if code := connect.CodeOf(err); code != connect.CodeFailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition (err: %v)", code, err)
	}
	if f.sender.settingsCalls() == 0 {
		t.Fatal("the App path did not read the thread's settings")
	}
	if f.sender.started() {
		t.Error("the run started above the ceiling")
	}
}

// TestAppSendNewerSettings proves a token that names a newer settings version
// makes the gateway fetch it from App before the run starts, and that a stale
// or unreachable answer is refused.
func TestAppSendNewerSettings(t *testing.T) {
	t.Parallel()
	ceiling := labels.Label{Level: "confidential", Compartments: []string{}}

	t.Run("App answers the token's version", func(t *testing.T) {
		stored := storedSettings("t1", "s1", 4, ceiling)
		f := newAppSendFixture(t, nil, stored)
		fresh := storedSettings("t1", "s1", 5, ceiling)
		f.app.SetSettings("s1", f.app.SignSettings(fresh))
		token := f.message("s1", "t1", 5, "", userMessages("hi")...)
		ctx, cancel := appTestContext(t)
		defer cancel()

		if _, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
			ThreadId: "s1",
			Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
		})); err != nil {
			t.Fatalf("SendMessage: %v", err)
		}
		if got := f.sender.sentInput().StartedSettings.Version; got != 5 {
			t.Fatalf("started settings version = %d, want 5", got)
		}
		if calls := f.app.Calls(); len(calls) != 1 {
			t.Fatalf("GetThreadSettings calls = %d, want 1", len(calls))
		}
		// The fetched document is the runtime's newest verified copy: it is
		// stored on the thread, so the run's per-step read sees version 5
		// rather than taking the stricter of 5 and the stale 4.
		puts, key := f.sender.stored()
		if len(puts) != 1 || puts[0].Version != 5 {
			t.Fatalf("stored settings = %+v, want one put of version 5", puts)
		}
		if want := agent.ThreadKey(tenancy.KeyFor(appSendIssuer, "t1"), appauth.InternalThreadID(appSendIssuer, "s1")); key != want {
			t.Errorf("put key = %q, want the derived internal id %q", key, want)
		}
	})

	t.Run("App answers an older version", func(t *testing.T) {
		stored := storedSettings("t1", "s1", 4, ceiling)
		f := newAppSendFixture(t, nil, stored)
		f.app.SetSettings("s1", f.app.SignSettings(storedSettings("t1", "s1", 4, ceiling)))
		token := f.message("s1", "t1", 5, "", userMessages("hi")...)
		ctx, cancel := appTestContext(t)
		defer cancel()

		_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
			ThreadId: "s1",
			Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
		}))
		if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
			t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
		}
		if f.sender.started() {
			t.Error("the run started on stale settings")
		}
		if puts, _ := f.sender.stored(); len(puts) != 0 {
			t.Errorf("stored settings = %+v, want none", puts)
		}
	})

	t.Run("App is down", func(t *testing.T) {
		stored := storedSettings("t1", "s1", 4, ceiling)
		f := newAppSendFixture(t, nil, stored)
		f.app.Down(true)
		token := f.message("s1", "t1", 5, "", userMessages("hi")...)
		ctx, cancel := appTestContext(t)
		defer cancel()

		_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
			ThreadId: "s1",
			Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
		}))
		if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
			t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
		}
		if f.sender.started() {
			t.Error("the run started while App was down")
		}
		if puts, _ := f.sender.stored(); len(puts) != 0 {
			t.Errorf("stored settings = %+v, want none", puts)
		}
	})
}

// keyVectorAppKey returns the app key vector from key-vectors.json for iss.
func keyVectorAppKey(t *testing.T, iss string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "contracts", "app-runtime-v1", "conformance", "key-vectors.json"))
	if err != nil {
		t.Fatalf("read key-vectors.json: %v", err)
	}
	var doc struct {
		Vectors []struct {
			Iss string `json:"iss"`
			AK  string `json:"ak"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decode key-vectors.json: %v", err)
	}
	for _, v := range doc.Vectors {
		if v.Iss == iss {
			return v.AK
		}
	}
	t.Fatalf("key-vectors.json has no vector for iss %q", iss)
	return ""
}

// TestRuntimeCallTokenCarriesKeyVectorApp proves the call token the gateway
// mints for App carries exactly the ap_ key of key-vectors.json for its iss
// (contract change A-1).
func TestRuntimeCallTokenCarriesKeyVectorApp(t *testing.T) {
	t.Parallel()
	ceiling := labels.Label{Level: "confidential", Compartments: []string{}}
	stored := storedSettings("t1", "s1", 4, ceiling)
	f := newAppSendFixture(t, nil, stored)
	fresh := storedSettings("t1", "s1", 5, ceiling)
	f.app.SetSettings("s1", f.app.SignSettings(fresh))
	token := f.message("s1", "t1", 5, "", userMessages("hi")...)
	ctx, cancel := appTestContext(t)
	defer cancel()

	if _, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
	})); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	calls := f.app.Calls()
	if len(calls) != 1 {
		t.Fatalf("GetThreadSettings calls = %d, want 1", len(calls))
	}
	want := keyVectorAppKey(t, appSendIssuer)
	if calls[0].App != want {
		t.Fatalf("call token app claim = %q, want key-vector ap_ key %q", calls[0].App, want)
	}
}

// TestSendMessageAfterSpaceMove proves a message token naming a newer settings
// version whose space moved is accepted, the fetched document is stored, and
// the run starts in the new space (R5-1).
func TestSendMessageAfterSpaceMove(t *testing.T) {
	t.Parallel()
	ceiling := labels.Label{Level: "confidential", Compartments: []string{}}
	stored := storedSettings("t1", "s1", 4, ceiling)
	f := newAppSendFixture(t, nil, stored)
	fresh := storedSettings("t1", "s1", 5, ceiling)
	fresh.Space = "sp2"
	f.app.SetSettings("s1", f.app.SignSettings(fresh))
	token := f.message("s1", "t1", 5, "", userMessages("hi")...)
	ctx, cancel := appTestContext(t)
	defer cancel()

	if _, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
	})); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if got := f.sender.sentInput().StartedSettings.Space; got != "sp2" {
		t.Fatalf("started space = %q, want sp2", got)
	}
	if got := f.sender.sentInput().Space; got != "sp2" {
		t.Fatalf("run space = %q, want sp2", got)
	}
	puts, _ := f.sender.stored()
	if len(puts) != 1 || puts[0].Version != 5 || puts[0].Space != "sp2" {
		t.Fatalf("stored settings = %+v, want one put of version 5 in sp2", puts)
	}
}

// TestSendMessageSpaceLessNewerSettings proves a message token naming a newer
// settings version on a space-less thread succeeds: the gateway fetches and
// stores the newer document and the call token carries an empty space.
func TestSendMessageSpaceLessNewerSettings(t *testing.T) {
	t.Parallel()
	ceiling := labels.Label{Level: "confidential", Compartments: []string{}}
	stored := storedSettings("t1", "s1", 4, ceiling)
	stored.Space = ""
	f := newAppSendFixture(t, nil, stored)
	fresh := storedSettings("t1", "s1", 5, ceiling)
	fresh.Space = ""
	f.app.SetSettings("s1", f.app.SignSettings(fresh))
	token := f.message("s1", "t1", 5, "", userMessages("hi")...)
	ctx, cancel := appTestContext(t)
	defer cancel()

	if _, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
	})); err != nil {
		t.Fatalf("SendMessage on a space-less thread: %v", err)
	}
	sent := f.sender.sentInput()
	if sent.StartedSettings.Version != 5 || sent.StartedSettings.Space != "" {
		t.Fatalf("started settings = version %d space %q, want version 5 with no space",
			sent.StartedSettings.Version, sent.StartedSettings.Space)
	}
	if sent.Space != "" {
		t.Fatalf("run space = %q, want empty", sent.Space)
	}
	puts, _ := f.sender.stored()
	if len(puts) != 1 || puts[0].Version != 5 || puts[0].Space != "" {
		t.Fatalf("stored settings = %+v, want one put of version 5 with no space", puts)
	}
}

// TestAppSendOneMessageOnly proves a App thread accepts exactly the new
// message: no history until R4.
func TestAppSendOneMessageOnly(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1,
		labels.Label{Level: "public", Compartments: []string{}})
	f := newAppSendFixture(t, nil, stored)
	token := f.message("s1", "t1", 1, "", userMessages("hi")...)
	ctx, cancel := appTestContext(t)
	defer cancel()

	_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{
			{Id: "m1", Role: "user", Content: "earlier"},
			{Id: "m2", Role: "user", Content: "now"},
		},
	}))
	if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
		t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
	}
	if f.sender.started() {
		t.Error("the run started with a history")
	}
}

// TestAppSendContinuationRefused proves a continuation is refused until R3.
func TestAppSendContinuationRefused(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1,
		labels.Label{Level: "public", Compartments: []string{}})
	f := newAppSendFixture(t, nil, stored)
	token := f.message("s1", "t1", 1, "")
	ctx, cancel := appTestContext(t)
	defer cancel()

	_, err := f.clients.threads.SendMessage(ctx, appSendRequest(token, &v1.SendMessageRequest{
		ThreadId: "s1",
		Continuation: &v1.Continuation{
			PrevRunId:   "r0",
			AppApproval: "compact-app-approval-jws",
		},
	}))
	if code := connect.CodeOf(err); code != connect.CodeUnimplemented {
		t.Fatalf("code = %v, want Unimplemented (err: %v)", code, err)
	}
	if f.sender.started() {
		t.Error("the run started from a continuation")
	}
}

// TestAppSendReplay proves the same message token is refused the second time.
func TestAppSendReplay(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1,
		labels.Label{Level: "public", Compartments: []string{}})
	f := newAppSendFixture(t, nil, stored)
	token := f.message("s1", "t1", 1, "", userMessages("hi")...)
	request := func() *connect.Request[v1.SendMessageRequest] {
		return appSendRequest(token, &v1.SendMessageRequest{
			ThreadId: "s1",
			Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
		})
	}
	ctx, cancel := appTestContext(t)
	defer cancel()

	if _, err := f.clients.threads.SendMessage(ctx, request()); err != nil {
		t.Fatalf("first SendMessage: %v", err)
	}
	_, err := f.clients.threads.SendMessage(ctx, request())
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("second code = %v, want Unauthenticated (err: %v)", code, err)
	}
}
