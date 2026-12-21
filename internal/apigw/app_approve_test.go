package apigw_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

const (
	approvalIssuer     = "https://app.example"
	approvalDeployment = "agent-runtime:test"
	approvalTenant     = "t1"
	approvalThread     = "s1"
	approvalRun        = "r1"
	approvalID         = "aw1"
	approvalMJTI       = "mjti1"
	approvalApprover   = "idn_approver_0000000000000001"
)

type approveSender struct {
	mu             sync.Mutex
	approvals      *approvalstate.Store
	transitionIn   runsignals.TransitionInput
	transitionKeys string
	transitionHits int
	transitionErr  error
	transitionOut  runsignals.TransitionResult
	deliverKey     string
	deliverIdem    string
	deliverInput   string
	deliverHits    int
	deliverErr     error
	resolves       int
}

func (s *approveSender) Call(ctx context.Context, service, key, handler string, in, out any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if handler == "Transition" {
		s.transitionHits++
		gi, _ := in.(runsignals.GateInput)
		s.transitionKeys = service + "/" + key + "/" + handler + " object " + gi.ObjectKey
		ti := gi.Transition
		s.transitionIn = ti
		if s.transitionErr != nil {
			return s.transitionErr
		}
		result := s.transitionOut
		if s.approvals != nil && ti.ApprovalKey != "" {
			won, cur, err := s.approvals.Transition(ctx, ti.ApprovalKey,
				approvalstate.Record{State: ti.From},
				approvalstate.Record{
					State: ti.To, Decision: ti.Decision, Approver: ti.Approver,
					Author: ti.Author, Confirmation: ti.Confirmation,
					ActionHash: ti.ActionHash,
				})
			if err != nil {
				return err
			}
			result = runsignals.TransitionResult{Won: won, Current: cur}
		}
		if out != nil {
			r, ok := out.(*runsignals.TransitionResult)
			if !ok {
				return fmt.Errorf("apigw_test: unexpected transition out %T", out)
			}
			*r = result
		}
		return nil
	}
	if service == agent.ApprovalDeliveryGateServiceName {
		s.deliverHits++
		s.deliverKey = service + "/" + key + "/" + handler
		gi, _ := in.(agent.GateDeliverInput)
		s.deliverInput = gi.ApprovalKey
		return s.deliverErr
	}
	return nil
}

func (s *approveSender) ResolveAwakeable(context.Context, string, any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resolves++
	return nil
}

// SendIdempotent records a one-way send with an idempotency key, which the
// gateway no longer makes (R3 Task 16g): a test asserts deliverIdem is empty.
func (s *approveSender) SendIdempotent(_ context.Context, service, key, handler, idempotencyKey string, _ any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deliverHits++
	s.deliverKey = service + "/" + key + "/" + handler
	s.deliverIdem = idempotencyKey
	return s.deliverErr
}

type approveFixture struct {
	t           *testing.T
	js          jetstream.JetStream
	app         *appfake.App
	appB        *appfake.App
	reg         *appauth.Registry
	sender      *approveSender
	runs        agentruntimev1connect.RunServiceClient
	records     *runrecord.Store
	approvals   *approvalstate.Store
	approvalKey string
	actionHash  string
	jtiSeq      int
	lastJTI     string
}

type approveFixtureOpts struct {
	pin             string
	wrongCert       bool
	clientCert      tls.Certificate
	noRecord        bool
	corruptRec      bool
	noRequestEvent  bool
	secondIssuer    bool
	secondIssuerPin string
	level           string
	phrase          string
}

func newApproveFixture(t *testing.T, opts approveFixtureOpts) *approveFixture {
	t.Helper()
	_, js := testenv.NATS(t)
	app := appfake.Start(t, appfake.Options{Iss: approvalIssuer, DeploymentID: approvalDeployment})
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	doc := fmt.Sprintf("deployment_id: %s\nissuers:\n  - iss: %s\n    name: app\n    jwks_url: %s\n    dev: true\n",
		approvalDeployment, approvalIssuer, app.JWKSURL())
	if opts.pin != "" {
		doc = fmt.Sprintf("deployment_id: %s\nissuers:\n  - iss: %s\n    name: app\n    jwks_url: %s\n    client_cert_sha256: %q\n    dev: true\n",
			approvalDeployment, approvalIssuer, app.JWKSURL(), opts.pin)
	}
	var appB *appfake.App
	if opts.secondIssuer {
		appB = appfake.Start(t, appfake.Options{Iss: "https://other.example", DeploymentID: approvalDeployment})
		if opts.secondIssuerPin != "" {
			doc += fmt.Sprintf("  - iss: https://other.example\n    name: other-app\n    jwks_url: %s\n    client_cert_sha256: %q\n    dev: true\n", appB.JWKSURL(), opts.secondIssuerPin)
		} else {
			doc += fmt.Sprintf("  - iss: https://other.example\n    name: other-app\n    jwks_url: %s\n    dev: true\n", appB.JWKSURL())
		}
	}
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuers: %v", err)
	}
	reg, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("load issuers: %v", err)
	}
	sender := &approveSender{transitionOut: runsignals.TransitionResult{
		Won: true,
		Current: approvalstate.Record{
			State: approvalstate.StateDecided, Decision: "approve",
			Approver: approvalApprover, Author: "approve:placeholder",
		},
	}}
	cfg := apigw.Config{
		DevAuth:      true,
		App:          reg,
		DeploymentID: approvalDeployment,
		Replay:       authn.NewMemoryReplayCache(),
	}
	var runs agentruntimev1connect.RunServiceClient
	if opts.pin != "" {
		srv := httptest.NewUnstartedServer(apigw.New(cfg, js, sender))
		srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		hc := srv.Client()
		switch {
		case len(opts.clientCert.Certificate) > 0:
			hc = clientWithCert(t, srv, opts.clientCert)
		case opts.wrongCert:
			hc = clientWithCert(t, srv, approvalClientCert(t, "wrong"))
		}
		runs = agentruntimev1connect.NewRunServiceClient(hc, srv.URL)
	} else {
		runs = newApproveClients(t, cfg, js, sender)
	}

	f := &approveFixture{
		t:      t,
		js:     js,
		app:    app,
		appB:   appB,
		reg:    reg,
		sender: sender,
		runs:   runs,
		jtiSeq: 0,
	}
	f.actionHash, err = appauth.ActionHash("write_note", json.RawMessage(`{"title":"test"}`))
	if err != nil {
		t.Fatalf("ActionHash: %v", err)
	}
	if opts.noRecord {
		f.publishApprovalRequested("single", "", "")
		return f
	}
	ctx := context.Background()
	records, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	f.records = records
	tk := tenancy.KeyFor(approvalIssuer, approvalTenant)
	if opts.corruptRec {
		kv, err := js.KeyValue(ctx, runrecord.BucketRuns)
		if err != nil {
			t.Fatalf("open runs bucket: %v", err)
		}
		key, _ := runrecord.Key(tk, approvalRun)
		if _, err := kv.Put(ctx, key, []byte("{not-json")); err != nil {
			t.Fatalf("corrupt record: %v", err)
		}
		return f
	}
	at := appauth.InternalThreadID(approvalIssuer, approvalThread)
	if err := records.Put(ctx, approvalRun, runrecord.Record{
		TenantKey: tk,
		IssuerKey: tenancy.IssuerKeyFor(approvalIssuer),
		AT:        at,
		MJTI:      approvalMJTI,
		Space:     "sp1",
		State:     runrecord.StateRunning,
	}); err != nil {
		t.Fatalf("runrecord.Put: %v", err)
	}
	approvals, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("approvalstate.Open: %v", err)
	}
	f.approvals = approvals
	key, err := approvalstate.Key(tk, approvalRun, approvalID)
	if err != nil {
		t.Fatalf("approvalstate.Key: %v", err)
	}
	f.approvalKey = key
	if _, err := approvals.Create(ctx, key, "run:"+approvalRun, f.actionHash); err != nil {
		t.Fatalf("approvalstate.Create: %v", err)
	}
	sender.approvals = approvals
	if opts.noRequestEvent {
		return f
	}
	level := opts.level
	if level == "" {
		level = "single"
	}
	f.publishApprovalRequested(level, opts.phrase, "")
	return f
}

// setRunRecordState rewrites the fixture run record's state.
func (f *approveFixture) setRunRecordState(t *testing.T, state string) {
	t.Helper()
	ctx := approveCtx(t)
	tk := tenancy.KeyFor(approvalIssuer, approvalTenant)
	rec, err := f.records.Get(ctx, tk, approvalRun)
	if err != nil {
		t.Fatalf("runrecord.Get: %v", err)
	}
	rec.State = state
	if err := f.records.Put(ctx, approvalRun, rec); err != nil {
		t.Fatalf("runrecord.Put: %v", err)
	}
}

// transitionApproval moves the fixture approval record through one CAS.
func (f *approveFixture) transitionApproval(t *testing.T, from, to approvalstate.Record) {
	t.Helper()
	won, cur, err := f.approvals.Transition(approveCtx(t), f.approvalKey, from, to)
	if err != nil || !won || cur.State != to.State {
		t.Fatalf("approval %s -> %s: won=%v state=%q err=%v", from.State, to.State, won, cur.State, err)
	}
}

// deleteApprovalRecord removes the fixture's approval record so it is unknown.
func (f *approveFixture) deleteApprovalRecord(t *testing.T) {
	t.Helper()
	ctx := approveCtx(t)
	kv, err := f.js.KeyValue(ctx, approvalstate.BucketApprovals)
	if err != nil {
		t.Fatalf("open approvals bucket: %v", err)
	}
	if err := kv.Delete(ctx, f.approvalKey); err != nil {
		t.Fatalf("delete approval record: %v", err)
	}
}

// publishResolved appends the approval.resolved event the run would publish.
func (f *approveFixture) publishResolved(t *testing.T, approved bool, reason string) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"name":        "approval.resolved",
		"approval_id": approvalID,
		"approved":    approved,
		"reason":      reason,
	})
	if err != nil {
		t.Fatalf("encode approval.resolved: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := events.NewPublisher(f.js).Publish(ctx, events.Event{
		TenantKey: tenancy.KeyFor(approvalIssuer, approvalTenant),
		RunID:     approvalRun,
		Type:      events.Custom,
		Payload:   payload,
	}); err != nil {
		t.Fatalf("publish approval.resolved: %v", err)
	}
}

func (f *approveFixture) publishApprovalRequested(level, phrase, actionHash string) {
	f.t.Helper()
	if actionHash == "" {
		actionHash = f.actionHash
	}
	args := json.RawMessage(`{"title":"test"}`)
	sum := sha256.Sum256(args)
	payload, err := json.Marshal(struct {
		Name       string          `json:"name"`
		ApprovalID string          `json:"approval_id"`
		Tool       string          `json:"tool"`
		Level      string          `json:"level"`
		Phrase     string          `json:"phrase,omitempty"`
		Arguments  json.RawMessage `json:"arguments"`
		Args       json.RawMessage `json:"args"`
		ArgsSHA256 string          `json:"args_sha256"`
		ActionHash string          `json:"action_hash"`
		Label      *labels.Label   `json:"label,omitempty"`
		TimeoutSec int             `json:"timeout_sec"`
	}{
		Name: "approval.requested", ApprovalID: approvalID, Tool: "write_note",
		Level: level, Phrase: phrase, Arguments: args, Args: args,
		ArgsSHA256: hex.EncodeToString(sum[:]), ActionHash: actionHash,
		Label: &labels.Label{Level: "internal"}, TimeoutSec: 600,
	})
	if err != nil {
		f.t.Fatalf("encode approval.requested: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := events.NewPublisher(f.js).Publish(ctx, events.Event{
		TenantKey: tenancy.KeyFor(approvalIssuer, approvalTenant),
		RunID:     approvalRun,
		Type:      events.Custom,
		Payload:   payload,
	}); err != nil {
		f.t.Fatalf("publish approval.requested: %v", err)
	}
}

func (f *approveFixture) command() string {
	f.t.Helper()
	return f.commandWith(nil)
}

func (f *approveFixture) commandWith(overrides map[string]any) string {
	f.t.Helper()
	now := time.Now()
	f.jtiSeq++
	claims := map[string]any{
		"tenant":       approvalTenant,
		"thread":       approvalThread,
		"mjti":         approvalMJTI,
		"run":          approvalRun,
		"approval":     approvalID,
		"action_hash":  f.actionHash,
		"approver":     approvalApprover,
		"decision":     "approve",
		"confirmation": "",
		"jti":          fmt.Sprintf("cmd-jti-%d-%d", now.UnixNano(), f.jtiSeq),
		"iat":          now.Unix(),
		"exp":          now.Unix() + 300,
	}
	for key, value := range overrides {
		claims[key] = value
	}
	f.lastJTI, _ = claims["jti"].(string)
	return f.app.SignApproval(claims)
}

func approveRequest(runID, approval, command string, approved bool) *connect.Request[v1.ApproveRequest] {
	return connect.NewRequest(&v1.ApproveRequest{
		RunId:       runID,
		ApprovalId:  approval,
		Approved:    approved,
		AppApproval: command,
	})
}

func newApproveClients(t *testing.T, cfg apigw.Config, js jetstream.JetStream, s apigw.ThreadSender) agentruntimev1connect.RunServiceClient {
	t.Helper()
	srv := httptest.NewServer(apigw.New(cfg, js, s))
	t.Cleanup(srv.Close)
	return agentruntimev1connect.NewRunServiceClient(srv.Client(), srv.URL)
}

func approvalClientCert(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create client certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func approvalCertPin(cert tls.Certificate) string {
	sum := sha256.Sum256(cert.Certificate[0])
	return hex.EncodeToString(sum[:])
}

func clientWithCert(t *testing.T, srv *httptest.Server, cert tls.Certificate) *http.Client {
	t.Helper()
	transport := srv.Client().Transport.(*http.Transport).Clone()
	tlsConfig := transport.TLSClientConfig.Clone()
	tlsConfig.Certificates = []tls.Certificate{cert}
	transport.TLSClientConfig = tlsConfig
	return &http.Client{Transport: transport, Timeout: 30 * time.Second}
}

func approveCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestAppApproveIDsMustMatch(t *testing.T) {
	f := newApproveFixture(t, approveFixtureOpts{})
	ctx := approveCtx(t)
	cases := []struct {
		name   string
		mutate func(*v1.ApproveRequest)
	}{
		{name: "run", mutate: func(r *v1.ApproveRequest) { r.RunId = "r2" }},
		{name: "approval", mutate: func(r *v1.ApproveRequest) { r.ApprovalId = "aw2" }},
		{name: "approved", mutate: func(r *v1.ApproveRequest) { r.Approved = false }},
		{name: "confirmation", mutate: func(r *v1.ApproveRequest) { r.Confirmation = "other" }},
	}
	for _, tc := range cases {
		raw := f.command()
		req := approveRequest(approvalRun, approvalID, raw, true)
		tc.mutate(req.Msg)
		if _, err := f.runs.Approve(ctx, req); err == nil {
			t.Errorf("%s mismatch: Approve succeeded, want refusal", tc.name)
		}
	}
	if f.sender.transitionHits != 0 || f.sender.deliverHits != 0 {
		t.Errorf("transition=%d deliver=%d, want 0", f.sender.transitionHits, f.sender.deliverHits)
	}
}

func TestAppApproveMismatchHash(t *testing.T) {
	f := newApproveFixture(t, approveFixtureOpts{})
	ctx := approveCtx(t)
	otherHash, err := appauth.ActionHash("write_note", json.RawMessage(`{"title":"other"}`))
	if err != nil {
		t.Fatalf("ActionHash: %v", err)
	}
	now := time.Now()
	raw := f.app.SignApproval(map[string]any{
		"tenant": approvalTenant, "thread": approvalThread, "mjti": approvalMJTI,
		"run": approvalRun, "approval": approvalID, "action_hash": otherHash,
		"approver": approvalApprover, "decision": "approve", "confirmation": "",
		"jti": "cmd-mismatch-hash", "iat": now.Unix(), "exp": now.Unix() + 300,
	})
	if _, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true)); err == nil {
		t.Fatal("Approve with a mismatched action hash succeeded")
	}
	if f.sender.transitionHits != 0 || f.sender.deliverHits != 0 {
		t.Errorf("transition=%d deliver=%d, want 0", f.sender.transitionHits, f.sender.deliverHits)
	}
}

// setApprovalRecordHash rewrites the stored approval record's action hash,
// preserving the rest of the record and its revision.
func (f *approveFixture) setApprovalRecordHash(t *testing.T, hash string) {
	t.Helper()
	ctx := approveCtx(t)
	kv, err := f.js.KeyValue(ctx, approvalstate.BucketApprovals)
	if err != nil {
		t.Fatalf("open approvals bucket: %v", err)
	}
	entry, err := kv.Get(ctx, f.approvalKey)
	if err != nil {
		t.Fatalf("get approval record: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(entry.Value(), &raw); err != nil {
		t.Fatalf("decode approval record: %v", err)
	}
	raw["action_hash"] = hash
	data, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("encode approval record: %v", err)
	}
	if _, err := kv.Update(ctx, f.approvalKey, data, entry.Revision()); err != nil {
		t.Fatalf("update approval record: %v", err)
	}
}

// TestApproveRecordActionHashMismatch proves the gateway checks the signed
// action hash against the approval RECORD's hash, not only the event's: a
// record whose hash differs from the matching event and command is refused
// before any CAS or delivery.
func TestApproveRecordActionHashMismatch(t *testing.T) {
	otherHash, err := appauth.ActionHash("write_note", json.RawMessage(`{"title":"other"}`))
	if err != nil {
		t.Fatalf("ActionHash: %v", err)
	}
	f := newApproveFixture(t, approveFixtureOpts{})
	f.setApprovalRecordHash(t, otherHash)
	ctx := approveCtx(t)
	raw := f.command() // matches the event's hash, not the record's
	_, err = f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true))
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("code = %v, want PermissionDenied (err: %v)", connect.CodeOf(err), err)
	}
	if f.sender.transitionHits != 0 || f.sender.deliverHits != 0 {
		t.Errorf("transition=%d deliver=%d, want 0", f.sender.transitionHits, f.sender.deliverHits)
	}
}

// TestApproveEmptyActionHashRefused proves a stored approval record with an
// empty ActionHash is refused at Approve, before any CAS or delivery: a record
// without its binding hash can never be decided.
func TestApproveEmptyActionHashRefused(t *testing.T) {
	f := newApproveFixture(t, approveFixtureOpts{})
	f.setApprovalRecordHash(t, "")
	ctx := approveCtx(t)
	raw := f.command()
	_, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true))
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("code = %v, want PermissionDenied (err: %v)", connect.CodeOf(err), err)
	}
	if f.sender.transitionHits != 0 || f.sender.deliverHits != 0 {
		t.Errorf("transition=%d deliver=%d, want 0", f.sender.transitionHits, f.sender.deliverHits)
	}
}

// TestApproveWithoutRequestEventRefused proves a pending approval record with
// no approval.requested event is refused as approval_not_pending with ZERO
// Transition calls: the gateway may not let a command win the CAS on a record
// whose hash the event did not bind.
func TestApproveWithoutRequestEventRefused(t *testing.T) {
	f := newApproveFixture(t, approveFixtureOpts{noRequestEvent: true})
	ctx := approveCtx(t)
	raw := f.command()
	_, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition (err: %v)", connect.CodeOf(err), err)
	}
	if !strings.Contains(err.Error(), "approval is no longer pending") {
		t.Errorf("error %q does not say the approval is no longer pending", err)
	}
	if f.sender.transitionHits != 0 || f.sender.deliverHits != 0 {
		t.Errorf("transition=%d deliver=%d, want 0", f.sender.transitionHits, f.sender.deliverHits)
	}
	rec, err := f.approvals.Get(ctx, f.approvalKey)
	if err != nil || rec.State != approvalstate.StatePending {
		t.Errorf("approval record = %+v (err %v), want pending", rec, err)
	}
}

// TestApproveWithoutRequestEventDecidedOtherRefused proves only E-3 re-delivery
// is allowed without a request event: a decided record with a different
// decision or approver still gets approval_not_pending with zero Transition
// calls.
func TestApproveWithoutRequestEventDecidedOtherRefused(t *testing.T) {
	cases := []struct {
		name     string
		decision string
		approver string
	}{
		{name: "other decision", decision: "reject", approver: approvalApprover},
		{name: "other approver", decision: "approve", approver: "idn_other_approver"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newApproveFixture(t, approveFixtureOpts{noRequestEvent: true})
			ctx := approveCtx(t)
			won, _, err := f.approvals.Transition(ctx, f.approvalKey,
				approvalstate.Record{State: approvalstate.StatePending},
				approvalstate.Record{
					State:    approvalstate.StateDecided,
					Decision: tc.decision,
					Approver: tc.approver,
					Author:   "approve:earlier",
				})
			if err != nil || !won {
				t.Fatalf("seed decision: won=%v err=%v", won, err)
			}
			raw := f.command()
			_, err = f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true))
			if connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("code = %v, want FailedPrecondition (err: %v)", connect.CodeOf(err), err)
			}
			if f.sender.transitionHits != 0 || f.sender.deliverHits != 0 {
				t.Errorf("transition=%d deliver=%d, want 0", f.sender.transitionHits, f.sender.deliverHits)
			}
		})
	}
}

// TestApproveWithoutRequestEventRedelivery proves the E-3 path without a
// request event: an already-decided record with the same decision and approver
// answers the original success and re-sends the delivery without a Transition.
func TestApproveWithoutRequestEventRedelivery(t *testing.T) {
	f := newApproveFixture(t, approveFixtureOpts{noRequestEvent: true})
	ctx := approveCtx(t)
	won, _, err := f.approvals.Transition(ctx, f.approvalKey,
		approvalstate.Record{State: approvalstate.StatePending},
		approvalstate.Record{
			State:    approvalstate.StateDecided,
			Decision: "approve",
			Approver: approvalApprover,
			Author:   "approve:earlier",
		})
	if err != nil || !won {
		t.Fatalf("seed decision: won=%v err=%v", won, err)
	}
	raw := f.command()
	if _, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true)); err != nil {
		t.Fatalf("E-3 re-delivery: %v", err)
	}
	if f.sender.transitionHits != 0 || f.sender.deliverHits != 1 {
		t.Errorf("transition=%d deliver=%d, want 0 transitions and 1 delivery", f.sender.transitionHits, f.sender.deliverHits)
	}
}

// TestAppApproveReplayedCommandRefused proves the exact same signed command
// cannot be replayed: the second delivery is refused by the replay cache and
// reaches neither the CAS nor ApprovalDelivery again.
func TestAppApproveReplayedCommandRefused(t *testing.T) {
	f := newApproveFixture(t, approveFixtureOpts{})
	ctx := approveCtx(t)
	raw := f.command()
	if _, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true)); err != nil {
		t.Fatalf("first Approve: %v", err)
	}
	_, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("replayed Approve code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
	}
	if f.sender.transitionHits != 1 || f.sender.deliverHits != 1 {
		t.Errorf("transition=%d deliver=%d, want 1 and 1", f.sender.transitionHits, f.sender.deliverHits)
	}
}

// TestAppApproveRedeliverySameDecision proves E-3: a freshly re-signed copy of
// the same decision answers the original success and re-sends the delivery. The
// CAS loses, the stored decision matches, and the gateway answers OK.
func TestAppApproveRedeliverySameDecision(t *testing.T) {
	f := newApproveFixture(t, approveFixtureOpts{})
	ctx := approveCtx(t)
	if _, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, f.command(), true)); err != nil {
		t.Fatalf("first Approve: %v", err)
	}
	if _, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, f.command(), true)); err != nil {
		t.Fatalf("re-signed same decision: %v", err)
	}
	if f.sender.transitionHits != 2 || f.sender.deliverHits != 2 {
		t.Errorf("transition=%d deliver=%d, want 2 and 2", f.sender.transitionHits, f.sender.deliverHits)
	}
	rec, err := f.approvals.Get(ctx, f.approvalKey)
	if err != nil || rec.State != approvalstate.StateDecided || rec.Decision != "approve" || rec.Approver != approvalApprover {
		t.Errorf("approval record = %+v (err %v), want decided approve by approver", rec, err)
	}
}

func TestAppApproveBindings(t *testing.T) {
	for _, field := range []string{"mjti", "thread", "tenant"} {
		t.Run(field, func(t *testing.T) {
			f := newApproveFixture(t, approveFixtureOpts{})
			ctx := approveCtx(t)
			now := time.Now()
			claims := map[string]any{
				"tenant": approvalTenant, "thread": approvalThread, "mjti": approvalMJTI,
				"run": approvalRun, "approval": approvalID, "action_hash": f.actionHash,
				"approver": approvalApprover, "decision": "approve", "confirmation": "",
				"jti": "cmd-bind-" + field, "iat": now.Unix(), "exp": now.Unix() + 300,
			}
			switch field {
			case "mjti":
				claims["mjti"] = "mjti-other"
			case "thread":
				claims["thread"] = "other-thread"
			case "tenant":
				claims["tenant"] = "other-tenant"
			}
			raw := f.app.SignApproval(claims)
			if _, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true)); err == nil {
				t.Fatalf("Approve with mismatched %s succeeded", field)
			}
			if f.sender.transitionHits != 0 || f.sender.deliverHits != 0 {
				t.Errorf("transition=%d deliver=%d, want 0", f.sender.transitionHits, f.sender.deliverHits)
			}
		})
	}
}

func TestAppApproveRecordBindings(t *testing.T) {
	at := appauth.InternalThreadID(approvalIssuer, approvalThread)
	base := runrecord.Record{
		TenantKey: tenancy.KeyFor(approvalIssuer, approvalTenant),
		IssuerKey: tenancy.IssuerKeyFor(approvalIssuer),
		AT:        at,
		MJTI:      approvalMJTI,
		State:     runrecord.StateRunning,
	}
	refused := func(t *testing.T, f *approveFixture) {
		t.Helper()
		ctx := approveCtx(t)
		raw := f.command()
		_, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true))
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("Approve code = %v, want PermissionDenied (err: %v)", connect.CodeOf(err), err)
		}
		if f.sender.transitionHits != 0 || f.sender.deliverHits != 0 {
			t.Errorf("transition=%d deliver=%d, want 0", f.sender.transitionHits, f.sender.deliverHits)
		}
	}
	t.Run("issuer", func(t *testing.T) {
		f := newApproveFixture(t, approveFixtureOpts{})
		rec := base
		rec.IssuerKey = tenancy.IssuerKeyFor("https://other.example")
		if err := f.records.Put(approveCtx(t), approvalRun, rec); err != nil {
			t.Fatalf("runrecord.Put: %v", err)
		}
		refused(t, f)
	})
	t.Run("tenant", func(t *testing.T) {
		f := newApproveFixture(t, approveFixtureOpts{})
		ctx := approveCtx(t)
		kv, err := f.js.KeyValue(ctx, runrecord.BucketRuns)
		if err != nil {
			t.Fatalf("open runs bucket: %v", err)
		}
		key, err := runrecord.Key(base.TenantKey, approvalRun)
		if err != nil {
			t.Fatalf("runrecord.Key: %v", err)
		}
		raw, err := json.Marshal(map[string]any{
			"tenant_key": tenancy.KeyFor(approvalIssuer, "other-tenant").String(),
			"issuer_key": base.IssuerKey.String(),
			"at":         base.AT,
			"mjti":       base.MJTI,
			"state":      base.State,
		})
		if err != nil {
			t.Fatalf("encode record: %v", err)
		}
		if _, err := kv.Put(ctx, key, raw); err != nil {
			t.Fatalf("put record: %v", err)
		}
		refused(t, f)
	})
	t.Run("pending approval", func(t *testing.T) {
		f := newApproveFixture(t, approveFixtureOpts{})
		rec := base
		rec.PendingApproval = "aw-other"
		if err := f.records.Put(approveCtx(t), approvalRun, rec); err != nil {
			t.Fatalf("runrecord.Put: %v", err)
		}
		refused(t, f)
	})
}

func TestAppApproveOtherTenantKey(t *testing.T) {
	f := newApproveFixture(t, approveFixtureOpts{secondIssuer: true})
	ctx := approveCtx(t)
	// Publish a run event under the command issuer's tenant key so the gateway
	// sees that the run belongs to another tenant key.
	publishRunStarted(t, f.js, approvalTenant, approvalRun, "u1", "sp1")
	now := time.Now()
	raw := f.appB.SignApproval(map[string]any{
		"tenant": approvalTenant, "thread": approvalThread, "mjti": approvalMJTI,
		"run": approvalRun, "approval": approvalID, "action_hash": f.actionHash,
		"approver": approvalApprover, "decision": "approve", "confirmation": "",
		"jti": "cmd-other-tenant", "iat": now.Unix(), "exp": now.Unix() + 300,
	})
	_, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true))
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("Approve for another tenant key code = %v, want NotFound (err: %v)", connect.CodeOf(err), err)
	}
}

func TestAppApproveOwnershipLookupErrorRefuses(t *testing.T) {
	t.Run("missing record", func(t *testing.T) {
		f := newApproveFixture(t, approveFixtureOpts{noRecord: true})
		ctx := approveCtx(t)
		raw := f.command()
		_, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true))
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("code = %v, want PermissionDenied (err: %v)", connect.CodeOf(err), err)
		}
		if f.sender.transitionHits != 0 || f.sender.deliverHits != 0 {
			t.Errorf("transition=%d deliver=%d, want 0", f.sender.transitionHits, f.sender.deliverHits)
		}
	})
	t.Run("decode error", func(t *testing.T) {
		f := newApproveFixture(t, approveFixtureOpts{corruptRec: true})
		ctx := approveCtx(t)
		raw := f.command()
		_, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true))
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("code = %v, want PermissionDenied (err: %v)", connect.CodeOf(err), err)
		}
	})
}

func TestAppApproveRequiresServiceCredential(t *testing.T) {
	cert := approvalClientCert(t, "good")
	f := newApproveFixture(t, approveFixtureOpts{pin: approvalCertPin(cert), wrongCert: true})
	ctx := approveCtx(t)
	raw := f.command()
	_, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("wrong certificate code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
	}
	if f.sender.transitionHits != 0 || f.sender.deliverHits != 0 {
		t.Errorf("transition=%d deliver=%d, want 0", f.sender.transitionHits, f.sender.deliverHits)
	}
}

func TestAppApproveCredentialOfOtherIssuer(t *testing.T) {
	// Issuer B's pinned certificate is presented for an issuer-A command. The
	// gateway checks the pin of the command's issuer (A), so the command is
	// refused even though the certificate belongs to another configured issuer.
	certA := approvalClientCert(t, "issuer-a")
	certB := approvalClientCert(t, "issuer-b")
	f := newApproveFixture(t, approveFixtureOpts{
		pin:             approvalCertPin(certA),
		clientCert:      certB,
		secondIssuer:    true,
		secondIssuerPin: approvalCertPin(certB),
	})
	ctx := approveCtx(t)
	raw := f.command()
	_, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
	}
	if f.sender.transitionHits != 0 || f.sender.deliverHits != 0 {
		t.Errorf("transition=%d deliver=%d, want 0", f.sender.transitionHits, f.sender.deliverHits)
	}
}

func TestApproveWithoutAppApprovalUnauthenticated(t *testing.T) {
	f := newApproveFixture(t, approveFixtureOpts{})
	ctx := approveCtx(t)
	for _, header := range []string{"", "Bearer " + tokenFor(t, approvalTenant, approvalThread)} {
		req := connect.NewRequest(&v1.ApproveRequest{
			RunId:      approvalRun,
			ApprovalId: approvalID,
			Approved:   true,
		})
		if header != "" {
			req.Header().Set("Authorization", header)
		}
		_, err := f.runs.Approve(ctx, req)
		if connect.CodeOf(err) != connect.CodeUnauthenticated || err == nil ||
			!strings.Contains(err.Error(), "app approval") {
			t.Errorf("Approve without app_approval (header=%q) code = %v, err = %v; want Unauthenticated naming the missing app approval", header, connect.CodeOf(err), err)
		}
	}
	if f.sender.transitionHits != 0 || f.sender.deliverHits != 0 {
		t.Errorf("transition=%d deliver=%d, want 0", f.sender.transitionHits, f.sender.deliverHits)
	}
}

func TestAppApproveConfirmation(t *testing.T) {
	f := newApproveFixture(t, approveFixtureOpts{level: "double", phrase: "delete 7"})
	ctx := approveCtx(t)

	now := time.Now()
	wrong := f.app.SignApproval(map[string]any{
		"tenant": approvalTenant, "thread": approvalThread, "mjti": approvalMJTI,
		"run": approvalRun, "approval": approvalID, "action_hash": f.actionHash,
		"approver": approvalApprover, "decision": "approve", "confirmation": "delete 8",
		"jti": "cmd-wrong-confirmation", "iat": now.Unix(), "exp": now.Unix() + 300,
	})
	if _, err := f.runs.Approve(ctx, connect.NewRequest(&v1.ApproveRequest{
		RunId: approvalRun, ApprovalId: approvalID, Approved: true,
		Confirmation: "delete 8", AppApproval: wrong,
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("wrong confirmation code = %v, want InvalidArgument (err: %v)", connect.CodeOf(err), err)
	}
	if f.sender.transitionHits != 0 {
		t.Fatalf("transition hits = %d, want 0 after wrong confirmation", f.sender.transitionHits)
	}
	right := f.app.SignApproval(map[string]any{
		"tenant": approvalTenant, "thread": approvalThread, "mjti": approvalMJTI,
		"run": approvalRun, "approval": approvalID, "action_hash": f.actionHash,
		"approver": approvalApprover, "decision": "approve", "confirmation": "delete 7",
		"jti": "cmd-right-confirmation", "iat": now.Unix(), "exp": now.Unix() + 300,
	})
	if _, err := f.runs.Approve(ctx, connect.NewRequest(&v1.ApproveRequest{
		RunId: approvalRun, ApprovalId: approvalID, Approved: true,
		Confirmation: "delete 7", AppApproval: right,
	})); err != nil {
		t.Fatalf("right confirmation: %v", err)
	}
}

func TestAppApproveConfirmationMismatchLimit(t *testing.T) {
	f := newApproveFixture(t, approveFixtureOpts{level: "double", phrase: "delete 7"})
	ctx := approveCtx(t)
	for i := 0; i < agent.MaxConfirmationAttempts; i++ {
		raw := f.commandWith(map[string]any{"confirmation": "delete wrong"})
		_, err := f.runs.Approve(ctx, connect.NewRequest(&v1.ApproveRequest{
			RunId: approvalRun, ApprovalId: approvalID, Approved: true,
			Confirmation: "delete wrong", AppApproval: raw,
		}))
		if connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("mismatch %d code = %v, want InvalidArgument (err: %v)", i+1, connect.CodeOf(err), err)
		}
		if i+1 < agent.MaxConfirmationAttempts {
			if f.sender.transitionHits != 0 {
				t.Fatalf("transition hits after mismatch %d = %d, want 0", i+1, f.sender.transitionHits)
			}
			continue
		}
		if f.sender.transitionHits != 1 {
			t.Fatalf("transition hits after the last mismatch = %d, want 1", f.sender.transitionHits)
		}
		if f.sender.transitionIn.Decision != "reject" || f.sender.transitionIn.Outcome != agent.ReasonConfirmationFailed {
			t.Errorf("transition input = %+v, want reject with confirmation failed", f.sender.transitionIn)
		}
		if f.sender.deliverHits != 1 {
			t.Errorf("delivery hits = %d, want 1", f.sender.deliverHits)
		}
	}
}

func TestAppApproveRequiresCommand(t *testing.T) {
	f := newApproveFixture(t, approveFixtureOpts{})
	ctx := approveCtx(t)
	_, err := f.runs.Approve(ctx, connect.NewRequest(&v1.ApproveRequest{
		RunId: approvalRun, ApprovalId: approvalID, Approved: true,
	}))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("Approve without app_approval code = %v, want Unauthenticated (err: %v)", code, err)
	}
	if f.sender.transitionHits != 0 || f.sender.deliverHits != 0 {
		t.Fatalf("transition=%d deliver=%d, want 0", f.sender.transitionHits, f.sender.deliverHits)
	}
}

func TestAppApproveRecordsApprover(t *testing.T) {
	var logs bytes.Buffer
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(prevLogger)

	f := newApproveFixture(t, approveFixtureOpts{})
	ctx := approveCtx(t)
	raw := f.command()
	resp, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true))
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if resp.Msg == nil {
		t.Fatal("Approve returned no response")
	}
	rec, err := f.approvals.Get(ctx, f.approvalKey)
	if err != nil {
		t.Fatalf("approvalstate.Get: %v", err)
	}
	if rec.Decision != "approve" || rec.Approver != approvalApprover || len(rec.Author) <= len("approve:") || rec.Author[:len("approve:")] != "approve:" {
		t.Fatalf("approval record = %+v", rec)
	}
	if rec.Author != f.sender.transitionIn.Author {
		t.Errorf("record Author = %q, want transition Author %q", rec.Author, f.sender.transitionIn.Author)
	}
	if want := "approve:" + f.lastJTI; rec.Author != want {
		t.Errorf("record Author = %q, want the command jti %q", rec.Author, want)
	}
	if f.sender.transitionIn.Approver != approvalApprover || f.sender.transitionIn.Decision != "approve" {
		t.Errorf("Transition input = %+v", f.sender.transitionIn)
	}
	if f.sender.transitionIn.ApprovalKey != f.approvalKey {
		t.Errorf("Transition ApprovalKey = %q, want approval key", f.sender.transitionIn.ApprovalKey)
	}
	objKey, err := runsignals.ObjectKey(tenancy.KeyFor(approvalIssuer, approvalTenant), approvalRun)
	if err != nil {
		t.Fatalf("runsignals.ObjectKey: %v", err)
	}
	if want := "RunSignalsGate//Transition object " + objKey; f.sender.transitionKeys != want {
		t.Errorf("transition call = %q, want %q", f.sender.transitionKeys, want)
	}
	// R3 Task 16g: the delivery is a call to the signed gate, naming the
	// approval key in its input, with no idempotency key (an outsider could
	// predict the approval key and cache a refusal under it).
	if f.sender.deliverKey != "ApprovalDeliveryGate//Deliver" {
		t.Errorf("delivery key = %q, want ApprovalDeliveryGate/Deliver", f.sender.deliverKey)
	}
	if f.sender.deliverInput != f.approvalKey {
		t.Errorf("delivery input = %q, want the approval key", f.sender.deliverInput)
	}
	if f.sender.deliverIdem != "" {
		t.Errorf("delivery idempotency key = %q, want none", f.sender.deliverIdem)
	}
	if strings.Contains(logs.String(), approvalApprover) {
		t.Errorf("the approver id appeared in the gateway logs")
	}
}

// TestApproveAfterContinuationSameDecision proves erratum E-3 / APNP-1 for an
// Approve that arrives after a continuation already moved the held record to
// decided with the same decision and approver: it answers the original success
// and re-sends delivery without a second approval CAS.
func TestApproveAfterContinuationSameDecision(t *testing.T) {
	f := newApproveFixture(t, approveFixtureOpts{})
	ctx := approveCtx(t)
	f.setRunRecordState(t, runrecord.StateHeld)
	f.transitionApproval(t, approvalstate.Record{State: approvalstate.StatePending},
		approvalstate.Record{State: approvalstate.StateHeld, Author: "run:" + approvalRun})
	f.transitionApproval(t, approvalstate.Record{State: approvalstate.StateHeld},
		approvalstate.Record{
			State: approvalstate.StateDecided, Decision: "approve",
			Approver: approvalApprover, Author: "continuation:r2",
		})
	f.publishResolved(t, true, "")
	if _, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, f.command(), true)); err != nil {
		t.Fatalf("Approve after continuation: %v", err)
	}
	if f.sender.deliverHits != 1 {
		t.Errorf("deliverHits = %d, want 1", f.sender.deliverHits)
	}
	rec, err := f.approvals.Get(ctx, f.approvalKey)
	if err != nil || rec.State != approvalstate.StateDecided || rec.Decision != "approve" || rec.Approver != approvalApprover {
		t.Errorf("approval record = %+v (err %v), want the continuation's decision", rec, err)
	}
}

// TestApproveAfterHoldRefused proves erratum E-3 / APNP-3 for held, expired and
// unknown approvals: each is refused with FailedPrecondition approval_not_pending
// before any Transition or delivery call.
func TestApproveAfterHoldRefused(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, f *approveFixture)
	}{
		{
			name: "held",
			setup: func(t *testing.T, f *approveFixture) {
				f.setRunRecordState(t, runrecord.StateHeld)
				f.transitionApproval(t, approvalstate.Record{State: approvalstate.StatePending},
					approvalstate.Record{State: approvalstate.StateHeld, Author: "run:" + approvalRun})
				f.publishResolved(t, false, "held")
			},
		},
		{
			name: "expired",
			setup: func(t *testing.T, f *approveFixture) {
				f.setRunRecordState(t, runrecord.StateFinished)
				f.transitionApproval(t, approvalstate.Record{State: approvalstate.StatePending},
					approvalstate.Record{State: approvalstate.StateExpired, Author: "run:" + approvalRun})
				f.publishResolved(t, false, "timeout")
			},
		},
		{
			name: "unknown",
			setup: func(t *testing.T, f *approveFixture) {
				f.setRunRecordState(t, runrecord.StateRunning)
				f.deleteApprovalRecord(t)
			},
		},
		{
			name: "finished run",
			setup: func(t *testing.T, f *approveFixture) {
				// The approval record and request event still look pending, but
				// the run has ended: the run-record state check refuses it.
				f.setRunRecordState(t, runrecord.StateFinished)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newApproveFixture(t, approveFixtureOpts{})
			tc.setup(t, f)
			ctx := approveCtx(t)
			raw := f.command()
			_, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true))
			if connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("code = %v, want FailedPrecondition (err: %v)", connect.CodeOf(err), err)
			}
			if !strings.Contains(err.Error(), "approval_not_pending") {
				t.Errorf("error = %q, want approval_not_pending", err)
			}
			if f.sender.transitionHits != 0 || f.sender.deliverHits != 0 {
				t.Errorf("transition=%d deliver=%d, want 0", f.sender.transitionHits, f.sender.deliverHits)
			}
		})
	}
}

// TestApproveDifferentDecisionRefused proves erratum E-3 / APNP-2: a command
// with another decision or another approver on a decided approval is refused
// with FailedPrecondition approval_not_pending and causes no second delivery.
func TestApproveDifferentDecisionRefused(t *testing.T) {
	cases := []struct {
		name      string
		overrides map[string]any
		approved  bool
	}{
		{name: "other decision", overrides: map[string]any{"decision": "reject"}, approved: false},
		{name: "other approver", overrides: map[string]any{"approver": "idn_other_approver"}, approved: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newApproveFixture(t, approveFixtureOpts{})
			ctx := approveCtx(t)
			if _, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, f.command(), true)); err != nil {
				t.Fatalf("first Approve: %v", err)
			}
			raw := f.commandWith(tc.overrides)
			_, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, tc.approved))
			if connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("code = %v, want FailedPrecondition (err: %v)", connect.CodeOf(err), err)
			}
			if !strings.Contains(err.Error(), "approval_not_pending") {
				t.Errorf("error = %q, want approval_not_pending", err)
			}
			if f.sender.deliverHits != 1 {
				t.Errorf("deliverHits = %d, want 1 (the refused command must not resolve again)", f.sender.deliverHits)
			}
			rec, err := f.approvals.Get(ctx, f.approvalKey)
			if err != nil || rec.State != approvalstate.StateDecided || rec.Decision != "approve" || rec.Approver != approvalApprover {
				t.Errorf("approval record = %+v (err %v), want the original approve decision", rec, err)
			}
		})
	}
}

// TestApproveSameJTIReplayRefused proves a byte-identical replay of a used
// command is refused as unauthenticated before any approval-state comparison,
// both after a success and after a refused command.
func TestApproveSameJTIReplayRefused(t *testing.T) {
	t.Run("after success", func(t *testing.T) {
		f := newApproveFixture(t, approveFixtureOpts{})
		ctx := approveCtx(t)
		raw := f.command()
		if _, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true)); err != nil {
			t.Fatalf("first Approve: %v", err)
		}
		_, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true))
		if connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("replayed Approve code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
		}
		if f.sender.transitionHits != 1 || f.sender.deliverHits != 1 {
			t.Errorf("transition=%d deliver=%d, want 1 and 1", f.sender.transitionHits, f.sender.deliverHits)
		}
	})
	t.Run("after refusal", func(t *testing.T) {
		f := newApproveFixture(t, approveFixtureOpts{})
		f.setRunRecordState(t, runrecord.StateHeld)
		ctx := approveCtx(t)
		raw := f.command()
		if _, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("first Approve on held code = %v, want FailedPrecondition (err: %v)", connect.CodeOf(err), err)
		}
		_, err := f.runs.Approve(ctx, approveRequest(approvalRun, approvalID, raw, true))
		if connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("replayed refused Approve code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
		}
	})
}

// TestApproverNotLogged proves the approver id from the signed command appears
// in no log line, span or metric label.
func TestApproverNotLogged(t *testing.T) {
	const canary = "idn_CANARY_APPROVER_5b7f2c"
	exp := tracetest.NewInMemoryExporter()
	t.Cleanup(telemetry.InstallTestExporter(exp))
	collectMetrics, restoreMetrics := telemetry.InstallTestMetricReader()
	t.Cleanup(restoreMetrics)
	logs := captureTestLogs(t)

	f := newApproveFixture(t, approveFixtureOpts{})
	ctx := approveCtx(t)
	if _, err := f.runs.Approve(ctx,
		approveRequest(approvalRun, approvalID, f.commandWith(map[string]any{"approver": canary}), true)); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	// A refused follow-up with the same canary approver must not leak it either.
	if _, err := f.runs.Approve(ctx,
		approveRequest(approvalRun, approvalID, f.commandWith(map[string]any{"approver": canary, "decision": "reject"}), false)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("refused follow-up code = %v, want FailedPrecondition (err: %v)", connect.CodeOf(err), err)
	}
	rec, err := f.approvals.Get(ctx, f.approvalKey)
	if err != nil {
		t.Fatalf("approvalstate.Get: %v", err)
	}
	if rec.Approver != canary {
		t.Fatalf("approval record approver = %q, want the signed approver", rec.Approver)
	}
	assertNoTelemetryLeaks(t, exp, collectMetrics(), logs.String(), canary)
}
