package apigw_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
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

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/kinauth"
	"github.com/laenenai/agent-runtime/internal/kinclient"
	"github.com/laenenai/agent-runtime/internal/kinfake"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/toolauth"
)

const (
	kinSendIssuer     = "https://kin.example"
	kinSendDeployment = "agent-runtime:test"
)

// kinSender answers the two Thread handlers the Kin SendMessage path calls: it
// serves the stored settings and records the SendInput a started run receives.
type kinSender struct {
	mu          sync.Mutex
	settings    kinauth.Settings
	settingsErr error
	last        agent.SendInput
	sent        bool
	sends       int
	settingsHit int
	settingsKey string
	sendKey     string
	puts        []kinauth.Settings
	putKey      string
}

func (s *kinSender) Call(_ context.Context, _ string, key, handler string, in, out any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch out := out.(type) {
	case *kinauth.Settings:
		s.settingsHit++
		s.settingsKey = key
		if s.settingsErr != nil {
			return s.settingsErr
		}
		*out = s.settings
		return nil
	case *agent.PutResult:
		put, ok := in.(kinauth.Settings)
		if !ok {
			return errors.New("apigw_test: unexpected PutSettings input type")
		}
		s.putKey = key
		s.puts = append(s.puts, put)
		*out = agent.PutResult{Version: put.Version}
		return nil
	case *agent.SendOutput:
		s.sendKey = key
		if in != nil {
			sent, ok := in.(*agent.SendInput)
			if !ok {
				return errors.New("apigw_test: unexpected Send input type")
			}
			s.last = *sent
			s.sent = true
			s.sends++
		}
		*out = agent.SendOutput{RunID: "r1"}
		return nil
	default:
		return fmt.Errorf("apigw_test: unexpected handler %q output %T", handler, out)
	}
}

func (s *kinSender) ResolveAwakeable(context.Context, string, any) error { return nil }

func (s *kinSender) sentInput() agent.SendInput {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

func (s *kinSender) started() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sent
}

func (s *kinSender) sendCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sends
}

func (s *kinSender) settingsCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settingsHit
}

func (s *kinSender) stored() ([]kinauth.Settings, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]kinauth.Settings(nil), s.puts...), s.putKey
}

func (s *kinSender) keyOfSend() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sendKey
}

// kinSendFixture is one gateway with a fake Kin, a runtime signer, the issuer
// registry that trusts the fake, and a client for Kin's settings RPC.
type kinSendFixture struct {
	kin     *kinfake.Kin
	sender  *kinSender
	clients clients
	js      jetstream.JetStream
}

func newKinSendFixture(t *testing.T, js jetstream.JetStream, stored kinauth.Settings) *kinSendFixture {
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

	kin := kinfake.Start(t, kinfake.Options{
		Iss:            kinSendIssuer,
		DeploymentID:   kinSendDeployment,
		RuntimeJWKSURL: jwks.URL,
	})
	if stored.Thread != "" {
		kin.SetSettings(stored.Thread, kin.SignSettings(stored))
	}

	path := filepath.Join(t.TempDir(), "kin-issuers.yaml")
	doc := fmt.Sprintf("deployment_id: %s\nissuers:\n  - iss: %s\n    jwks_url: %s\n    typs: [kin-thread-settings+jwt, kin-message+jwt, kin-approval+jwt, kin-control+jwt]\n    dev: true\n",
		kinSendDeployment, kinSendIssuer, kin.JWKSURL())
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuer file: %v", err)
	}
	registry, err := kinauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("load issuers: %v", err)
	}
	client, err := kinclient.New(kin.Endpoint(), nil)
	if err != nil {
		t.Fatalf("kin client: %v", err)
	}

	sender := &kinSender{settings: stored}
	c := newClients(t, apigw.Config{
		DevAuth:      true,
		Kin:          registry,
		DeploymentID: kinSendDeployment,
		KinClient:    client,
		KinSigner:    signer,
	}, js, sender)
	return &kinSendFixture{kin: kin, sender: sender, clients: c, js: js}
}

// message signs a message token for the fixture's issuer and deployment.
func (f *kinSendFixture) message(thread, tenant string, version uint64, inputs string) string {
	now := time.Now()
	return f.kin.SignMessage(kinauth.MessageToken{
		Iss:             kinSendIssuer,
		Sub:             "u1",
		Tenant:          tenant,
		Thread:          thread,
		SettingsVersion: version,
		Inputs:          inputs,
		JTI:             fmt.Sprintf("j%d", now.UnixNano()),
		IAT:             now.Unix(),
		EXP:             now.Unix() + 900,
	})
}

// storedSettings is a valid document a thread holds before a message arrives.
func storedSettings(tenant, thread string, version uint64, ceiling labels.Label) kinauth.Settings {
	return kinauth.Settings{
		Iss:     kinSendIssuer,
		Aud:     kinSendDeployment,
		Thread:  thread,
		Tenant:  tenant,
		Space:   "sp1",
		Owner:   "o1",
		IAT:     time.Now().Unix(),
		Version: version,
		Ceiling: ceiling,
		Limits: kinauth.Limits{
			ModelCalls:         10,
			Seconds:            60,
			MaxApprovalsPerRun: 1,
			MaxRunSeconds:      120,
		},
		ApprovalWaitSeconds: 10,
		ApprovalHoldSeconds: 600,
		ModelPolicy: kinauth.ModelPolicy{
			AllowedClasses: []string{"MODEL_CLASS_PUBLIC", "MODEL_CLASS_LOCAL"},
		},
	}
}

// devInput builds one dev file and the manifest entry the message token commits
// to for it.
func devInput(t *testing.T, name, content, level string, compartments []string) (*v1.DevFile, kinauth.InputEntry) {
	t.Helper()
	sum := sha256.Sum256([]byte(content))
	file := &v1.DevFile{Name: name, Content: []byte(content), Level: level, Compartments: compartments}
	label, err := labels.Parse(level, compartments)
	if err != nil {
		t.Fatalf("test label: %v", err)
	}
	return file, kinauth.InputEntry{Set: "dev", Name: name, SHA256: hex.EncodeToString(sum[:]), Label: label}
}

func inputsDigest(t *testing.T, entries ...kinauth.InputEntry) string {
	t.Helper()
	digest, err := kinauth.InputsDigest(entries)
	if err != nil {
		t.Fatalf("InputsDigest: %v", err)
	}
	return digest
}

func kinSendRequest(token string, req *v1.SendMessageRequest) *connect.Request[v1.SendMessageRequest] {
	out := connect.NewRequest(req)
	out.Header().Set("Authorization", "Bearer "+token)
	return out
}

func kinTestContext(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	return context.WithTimeout(context.Background(), 10*time.Second)
}

// TestLegacyTokenCannotReachKinThread proves a run token naming a derived Kin
// thread id (`kt_...`) cannot reach that thread through any legacy path. The
// answer is one fixed PermissionDenied and no Restate call.
func TestLegacyTokenCannotReachKinThread(t *testing.T) {
	t.Parallel()
	fs := &fakeSender{runID: "r1"}
	c := newClients(t, apigw.Config{DevAuth: true}, nil, fs)
	ctx, cancel := kinTestContext(t)
	defer cancel()

	const refusal = "the thread id is not available to this caller"
	threadID := "kt_" + strings.Repeat("0", 61)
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

	if got := fs.snapshot(); got.service != "" {
		t.Fatalf("a legacy path reached %s/%s/%s", got.service, got.key, got.handler)
	}
}

// TestKinSendHappy proves a verified message starts the run on a Kin thread with
// the input label joined into the start label.
func TestKinSendHappy(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	stored := storedSettings("t1", "s1", 1,
		labels.Label{Level: "confidential", Compartments: []string{"hr"}})
	f := newKinSendFixture(t, js, stored)

	dev, first := devInput(t, "brief.txt", "brief", "internal", nil)
	dev2, second := devInput(t, "salaries.txt", "salaries", "confidential", []string{"hr"})
	token := f.message("s1", "t1", 1, inputsDigest(t, first, second))
	ctx, cancel := kinTestContext(t)
	defer cancel()

	res, err := f.clients.threads.SendMessage(ctx, kinSendRequest(token, &v1.SendMessageRequest{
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
	if !sent.KinThread {
		t.Error("the run was not marked as a Kin thread")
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
	wantKey := agent.ThreadKey(tenancy.KeyFor(kinSendIssuer, "t1"), kinauth.InternalThreadID(kinSendIssuer, "s1"))
	if got := f.sender.keyOfSend(); got != wantKey {
		t.Errorf("thread key = %q, want the derived internal id %q", got, wantKey)
	}
}

// TestKinSendThreadMismatch proves a token for one thread cannot start a run on
// another.
func TestKinSendThreadMismatch(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1,
		labels.Label{Level: "public", Compartments: []string{}})
	f := newKinSendFixture(t, nil, stored)
	ctx, cancel := kinTestContext(t)
	defer cancel()

	// A matching message proves the Kin path itself works; the mismatch below
	// must then add no second send.
	good := f.message("s1", "t1", 1, "")
	if _, err := f.clients.threads.SendMessage(ctx, kinSendRequest(good, &v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
	})); err != nil {
		t.Fatalf("matching SendMessage: %v", err)
	}
	before := f.sender.sendCount()

	token := f.message("s1", "t1", 1, "")
	_, err := f.clients.threads.SendMessage(ctx, kinSendRequest(token, &v1.SendMessageRequest{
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

// TestKinSendTenantMismatch proves the stored thread's tenant must equal the
// token's tenant.
func TestKinSendTenantMismatch(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t2", "s1", 1,
		labels.Label{Level: "public", Compartments: []string{}})
	f := newKinSendFixture(t, nil, stored)
	token := f.message("s1", "t1", 1, "")
	ctx, cancel := kinTestContext(t)
	defer cancel()

	_, err := f.clients.threads.SendMessage(ctx, kinSendRequest(token, &v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
	}))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
	}
	if f.sender.settingsCalls() == 0 {
		t.Fatal("the Kin path did not read the thread's settings")
	}
	if f.sender.started() {
		t.Error("the run started for a tenant mismatch")
	}
}

// TestKinSendUnusableTenant proves a tenant the runtime cannot put in a Restate
// key is refused before any key is built.
func TestKinSendUnusableTenant(t *testing.T) {
	t.Parallel()
	tenant := strings.Repeat("t", 65) // valid in a signed object, too long for natsx.
	stored := storedSettings(tenant, "s1", 1,
		labels.Label{Level: "public", Compartments: []string{}})
	f := newKinSendFixture(t, nil, stored)
	token := f.message("s1", tenant, 1, "")
	ctx, cancel := kinTestContext(t)
	defer cancel()

	_, err := f.clients.threads.SendMessage(ctx, kinSendRequest(token, &v1.SendMessageRequest{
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

// TestKinSendStoredThreadMismatch proves the stored document must bind to the
// same raw thread and issuer the message token names.
func TestKinSendStoredThreadMismatch(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		mutate func(*kinauth.Settings)
	}{
		{
			name: "raw thread",
			mutate: func(s *kinauth.Settings) {
				s.Thread = "s2"
			},
		},
		{
			name: "issuer",
			mutate: func(s *kinauth.Settings) {
				s.Iss = "https://other.example"
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stored := storedSettings("t1", "s1", 1,
				labels.Label{Level: "public", Compartments: []string{}})
			tt.mutate(&stored)
			f := newKinSendFixture(t, nil, stored)
			token := f.message("s1", "t1", 1, "")
			ctx, cancel := kinTestContext(t)
			defer cancel()

			_, err := f.clients.threads.SendMessage(ctx, kinSendRequest(token, &v1.SendMessageRequest{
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

// TestKinSendUnknownThread proves a token for a thread this runtime does not
// hold starts nothing.
func TestKinSendUnknownThread(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1,
		labels.Label{Level: "public", Compartments: []string{}})
	f := newKinSendFixture(t, nil, stored)
	f.sender.settingsErr = errors.New("apigw_test: thread not found")
	token := f.message("s1", "t1", 1, "")
	ctx, cancel := kinTestContext(t)
	defer cancel()

	_, err := f.clients.threads.SendMessage(ctx, kinSendRequest(token, &v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
	}))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
	}
	if f.sender.settingsCalls() == 0 {
		t.Fatal("the Kin path did not read the thread's settings")
	}
	if f.sender.started() {
		t.Error("the run started for an unknown thread")
	}
}

// TestKinSendInputsMismatch proves the token's input digest and the request's
// manifest must both be present and agree.
func TestKinSendInputsMismatch(t *testing.T) {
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
				return inputsDigest(t, kinauth.InputEntry{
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
			f := newKinSendFixture(t, nil, stored)
			token := f.message("s1", "t1", 1, tt.token(t))
			ctx, cancel := kinTestContext(t)
			defer cancel()

			_, err := f.clients.threads.SendMessage(ctx, kinSendRequest(token, tt.req(t)))
			if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
				t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
			}
			if f.sender.settingsCalls() == 0 {
				t.Fatal("the Kin path did not read the thread's settings")
			}
			if f.sender.started() {
				t.Error("the run started with mismatched inputs")
			}
		})
	}
}

// TestKinSendAboveCeiling proves a start label the thread's ceiling does not
// cover is refused as failed_precondition.
func TestKinSendAboveCeiling(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1,
		labels.Label{Level: "public", Compartments: []string{}})
	f := newKinSendFixture(t, nil, stored)
	dev, entry := devInput(t, "brief.txt", "brief", "internal", nil)
	token := f.message("s1", "t1", 1, inputsDigest(t, entry))
	ctx, cancel := kinTestContext(t)
	defer cancel()

	_, err := f.clients.threads.SendMessage(ctx, kinSendRequest(token, &v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
		DevFiles: []*v1.DevFile{dev},
	}))
	if code := connect.CodeOf(err); code != connect.CodeFailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition (err: %v)", code, err)
	}
	if f.sender.settingsCalls() == 0 {
		t.Fatal("the Kin path did not read the thread's settings")
	}
	if f.sender.started() {
		t.Error("the run started above the ceiling")
	}
}

// TestKinSendNewerSettings proves a token that names a newer settings version
// makes the gateway fetch it from Kin before the run starts, and that a stale
// or unreachable answer is refused.
func TestKinSendNewerSettings(t *testing.T) {
	t.Parallel()
	ceiling := labels.Label{Level: "confidential", Compartments: []string{}}

	t.Run("Kin answers the token's version", func(t *testing.T) {
		stored := storedSettings("t1", "s1", 4, ceiling)
		f := newKinSendFixture(t, nil, stored)
		fresh := storedSettings("t1", "s1", 5, ceiling)
		f.kin.SetSettings("s1", f.kin.SignSettings(fresh))
		token := f.message("s1", "t1", 5, "")
		ctx, cancel := kinTestContext(t)
		defer cancel()

		if _, err := f.clients.threads.SendMessage(ctx, kinSendRequest(token, &v1.SendMessageRequest{
			ThreadId: "s1",
			Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
		})); err != nil {
			t.Fatalf("SendMessage: %v", err)
		}
		if got := f.sender.sentInput().StartedSettings.Version; got != 5 {
			t.Fatalf("started settings version = %d, want 5", got)
		}
		if calls := f.kin.Calls(); len(calls) != 1 {
			t.Fatalf("GetThreadSettings calls = %d, want 1", len(calls))
		}
		// The fetched document is the runtime's newest verified copy: it is
		// stored on the thread, so the run's per-step read sees version 5
		// rather than taking the stricter of 5 and the stale 4.
		puts, key := f.sender.stored()
		if len(puts) != 1 || puts[0].Version != 5 {
			t.Fatalf("stored settings = %+v, want one put of version 5", puts)
		}
		if want := agent.ThreadKey(tenancy.KeyFor(kinSendIssuer, "t1"), kinauth.InternalThreadID(kinSendIssuer, "s1")); key != want {
			t.Errorf("put key = %q, want the derived internal id %q", key, want)
		}
	})

	t.Run("Kin answers an older version", func(t *testing.T) {
		stored := storedSettings("t1", "s1", 4, ceiling)
		f := newKinSendFixture(t, nil, stored)
		f.kin.SetSettings("s1", f.kin.SignSettings(storedSettings("t1", "s1", 4, ceiling)))
		token := f.message("s1", "t1", 5, "")
		ctx, cancel := kinTestContext(t)
		defer cancel()

		_, err := f.clients.threads.SendMessage(ctx, kinSendRequest(token, &v1.SendMessageRequest{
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

	t.Run("Kin is down", func(t *testing.T) {
		stored := storedSettings("t1", "s1", 4, ceiling)
		f := newKinSendFixture(t, nil, stored)
		f.kin.Down(true)
		token := f.message("s1", "t1", 5, "")
		ctx, cancel := kinTestContext(t)
		defer cancel()

		_, err := f.clients.threads.SendMessage(ctx, kinSendRequest(token, &v1.SendMessageRequest{
			ThreadId: "s1",
			Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
		}))
		if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
			t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
		}
		if f.sender.started() {
			t.Error("the run started while Kin was down")
		}
		if puts, _ := f.sender.stored(); len(puts) != 0 {
			t.Errorf("stored settings = %+v, want none", puts)
		}
	})
}

// TestKinSendOneMessageOnly proves a Kin thread accepts exactly the new
// message: no history until R4.
func TestKinSendOneMessageOnly(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1,
		labels.Label{Level: "public", Compartments: []string{}})
	f := newKinSendFixture(t, nil, stored)
	token := f.message("s1", "t1", 1, "")
	ctx, cancel := kinTestContext(t)
	defer cancel()

	_, err := f.clients.threads.SendMessage(ctx, kinSendRequest(token, &v1.SendMessageRequest{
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

// TestKinSendContinuationRefused proves a continuation is refused until R3.
func TestKinSendContinuationRefused(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1,
		labels.Label{Level: "public", Compartments: []string{}})
	f := newKinSendFixture(t, nil, stored)
	token := f.message("s1", "t1", 1, "")
	ctx, cancel := kinTestContext(t)
	defer cancel()

	_, err := f.clients.threads.SendMessage(ctx, kinSendRequest(token, &v1.SendMessageRequest{
		ThreadId: "s1",
		Continuation: &v1.Continuation{
			PrevRunId:   "r0",
			AppApproval: "compact-kin-approval-jws",
		},
	}))
	if code := connect.CodeOf(err); code != connect.CodeUnimplemented {
		t.Fatalf("code = %v, want Unimplemented (err: %v)", code, err)
	}
	if f.sender.started() {
		t.Error("the run started from a continuation")
	}
}

// TestKinSendReplay proves the same message token is refused the second time.
func TestKinSendReplay(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1,
		labels.Label{Level: "public", Compartments: []string{}})
	f := newKinSendFixture(t, nil, stored)
	token := f.message("s1", "t1", 1, "")
	request := func() *connect.Request[v1.SendMessageRequest] {
		return kinSendRequest(token, &v1.SendMessageRequest{
			ThreadId: "s1",
			Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
		})
	}
	ctx, cancel := kinTestContext(t)
	defer cancel()

	if _, err := f.clients.threads.SendMessage(ctx, request()); err != nil {
		t.Fatalf("first SendMessage: %v", err)
	}
	_, err := f.clients.threads.SendMessage(ctx, request())
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("second code = %v, want Unauthenticated (err: %v)", code, err)
	}
}
