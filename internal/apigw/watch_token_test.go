package apigw_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

const (
	watchIssuer      = "https://watch.example"
	watchOtherIssuer = "https://watch-other.example"
	watchDeployment  = "agent-runtime:test"
	watchTenantID    = "t1"
	watchRunID       = "r1"
	watchAbsentRunID = "r404"
)

type watchFixtureOpts struct {
	clock        func() time.Time
	secondIssuer bool
}

type watchFixture struct {
	t       *testing.T
	js      jetstream.JetStream
	app     *appfake.App
	appB    *appfake.App
	runs    agentruntimev1connect.RunServiceClient
	runsB   agentruntimev1connect.RunServiceClient
	records *runrecord.Store
	srv     *httptest.Server
	seq     atomic.Int64
	clock   func() time.Time
}

func newWatchFixture(t *testing.T, opts watchFixtureOpts) *watchFixture {
	t.Helper()
	_, js := testenv.NATS(t)
	app := appfake.Start(t, appfake.Options{Iss: watchIssuer, DeploymentID: watchDeployment})
	cert := approvalClientCert(t, "watch-client")
	doc := fmt.Sprintf("deployment_id: %s\nissuers:\n  - iss: %s\n    jwks_url: %s\n    client_cert_sha256: %q\n    dev: true\n",
		watchDeployment, watchIssuer, app.JWKSURL(), approvalCertPin(cert))
	var appB *appfake.App
	var certB tls.Certificate
	if opts.secondIssuer {
		appB = appfake.Start(t, appfake.Options{Iss: watchOtherIssuer, DeploymentID: watchDeployment})
		certB = approvalClientCert(t, "watch-client-b")
		doc += fmt.Sprintf("  - iss: %s\n    jwks_url: %s\n    client_cert_sha256: %q\n    dev: true\n",
			watchOtherIssuer, appB.JWKSURL(), approvalCertPin(certB))
	}
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuers: %v", err)
	}
	reg, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("load issuers: %v", err)
	}
	replay := authn.NewMemoryReplayCache()
	cfg := apigw.Config{
		DevAuth:      true,
		App:          reg,
		DeploymentID: watchDeployment,
		Replay:       replay,
		Clock:        opts.clock,
	}
	srv := httptest.NewUnstartedServer(apigw.New(cfg, js, nil))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	hc := clientWithCert(t, srv, cert)
	runsB := agentruntimev1connect.NewRunServiceClient(hc, srv.URL)
	if len(certB.Certificate) > 0 {
		runsB = agentruntimev1connect.NewRunServiceClient(clientWithCert(t, srv, certB), srv.URL)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	records, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	return &watchFixture{
		t:       t,
		js:      js,
		app:     app,
		appB:    appB,
		runs:    agentruntimev1connect.NewRunServiceClient(hc, srv.URL),
		runsB:   runsB,
		records: records,
		srv:     srv,
		clock:   opts.clock,
	}
}

func (f *watchFixture) now() time.Time {
	if f.clock != nil {
		return f.clock()
	}
	return time.Now()
}

func (f *watchFixture) signWatch(app *appfake.App, iss, tenant, runID string, iat, exp int64) string {
	f.t.Helper()
	n := f.seq.Add(1)
	return app.SignWatch(appauth.WatchToken{
		Iss:    iss,
		Tenant: tenant,
		Run:    runID,
		JTI:    fmt.Sprintf("wjti_%d_%d", time.Now().UnixNano(), n),
		IAT:    iat,
		EXP:    exp,
	})
}

func (f *watchFixture) token(app *appfake.App, iss, tenant, runID string) string {
	now := f.now()
	return f.signWatch(app, iss, tenant, runID, now.Unix(), now.Add(60*time.Second).Unix())
}

func (f *watchFixture) seedRun(iss, tenant, runID string, types ...events.Type) tenancy.Key {
	f.t.Helper()
	tk := tenancy.KeyFor(iss, tenant)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := f.records.Put(ctx, runID, runrecord.Record{
		TenantKey: tk,
		IssuerKey: tenancy.IssuerKeyFor(iss),
		AT:        appauth.InternalThreadID(iss, "thr_1"),
		MJTI:      "mjti_1",
		Space:     "spc_1",
		State:     runrecord.StateRunning,
	}); err != nil {
		f.t.Fatalf("runrecord.Put: %v", err)
	}
	f.publish(tk, runID, types...)
	return tk
}

func (f *watchFixture) publish(tk tenancy.Key, runID string, types ...events.Type) {
	f.t.Helper()
	if len(types) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pub := events.NewPublisher(f.js)
	for _, typ := range types {
		if err := pub.Publish(ctx, events.Event{
			TenantKey: tk,
			RunID:     runID,
			Type:      typ,
			TS:        time.Now().UTC(),
		}); err != nil {
			f.t.Fatalf("publish %s: %v", typ, err)
		}
	}
}

func watchReq(runID, raw string) *connect.Request[v1.WatchRunRequest] {
	req := connect.NewRequest(&v1.WatchRunRequest{RunId: runID})
	if raw != "" {
		req.Header().Set("Authorization", "Bearer "+raw)
	}
	return req
}

func watchEvents(ctx context.Context, runs agentruntimev1connect.RunServiceClient, runID, raw string) ([]*v1.RunEvent, error) {
	return drainStream(runs.WatchRun(ctx, watchReq(runID, raw)))
}

func watchErr(ctx context.Context, t *testing.T, runs agentruntimev1connect.RunServiceClient, runID, raw string) error {
	t.Helper()
	got, err := watchEvents(ctx, runs, runID, raw)
	if len(got) != 0 {
		t.Fatalf("WatchRun delivered %d events, want none", len(got))
	}
	return err
}

func requireWatchErrorIdentical(t *testing.T, what string, got, want error) {
	t.Helper()
	if got == nil || want == nil {
		t.Fatalf("%s: got %v, want %v", what, got, want)
	}
	if gc, wc := connect.CodeOf(got), connect.CodeOf(want); gc != wc {
		t.Fatalf("%s: code = %v, want %v (err: %v)", what, gc, wc, got)
	}
	var ge, we *connect.Error
	if !errors.As(got, &ge) || !errors.As(want, &we) {
		t.Fatalf("%s: errors are not Connect errors: %T / %T", what, got, want)
	}
	if ge.Message() != we.Message() {
		t.Fatalf("%s: message = %q, want %q", what, ge.Message(), we.Message())
	}
}

func TestWatchNoTokenRefused(t *testing.T) {
	t.Parallel()
	f := newWatchFixture(t, watchFixtureOpts{})
	f.seedRun(watchIssuer, watchTenantID, watchRunID, events.RunStarted, events.RunFinished)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	t.Run("certificate_without_token", func(t *testing.T) {
		err := watchErr(ctx, t, f.runs, watchRunID, "")
		if connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
		}
	})
	t.Run("run_token_not_accepted", func(t *testing.T) {
		err := watchErr(ctx, t, f.runs, watchRunID, tokenFor(t, watchTenantID, "thr_1"))
		if connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
		}
	})
	t.Run("token_without_certificate", func(t *testing.T) {
		client := agentruntimev1connect.NewRunServiceClient(f.srv.Client(), f.srv.URL)
		raw := f.token(f.app, watchIssuer, watchTenantID, watchRunID)
		err := watchErr(ctx, t, client, watchRunID, raw)
		if connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
		}
	})
	t.Run("token_with_wrong_certificate", func(t *testing.T) {
		wrong := approvalClientCert(t, "watch-wrong")
		client := agentruntimev1connect.NewRunServiceClient(clientWithCert(t, f.srv, wrong), f.srv.URL)
		raw := f.token(f.app, watchIssuer, watchTenantID, watchRunID)
		err := watchErr(ctx, t, client, watchRunID, raw)
		if connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
		}
	})
	t.Run("invalid_tenant_id_in_token", func(t *testing.T) {
		now := time.Now()
		raw := f.signWatch(f.app, watchIssuer, "org:1", watchRunID, now.Unix(), now.Add(60*time.Second).Unix())
		err := watchErr(ctx, t, f.runs, watchRunID, raw)
		if connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
		}
	})
	t.Run("invalid_run_id_in_request", func(t *testing.T) {
		now := time.Now()
		raw := f.signWatch(f.app, watchIssuer, watchTenantID, "bad:run", now.Unix(), now.Add(60*time.Second).Unix())
		err := watchErr(ctx, t, f.runs, "bad:run", raw)
		if connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("code = %v, want InvalidArgument (err: %v)", connect.CodeOf(err), err)
		}
	})
}

func TestWatchOtherTenantRun(t *testing.T) {
	t.Parallel()
	f := newWatchFixture(t, watchFixtureOpts{secondIssuer: true})
	// No events are published for the owned run, so the run record is the only
	// ownership source: removing that check leaves the stream open rather than
	// answering NotFound.
	f.seedRun(watchIssuer, watchTenantID, watchRunID)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	otherTenant := watchErr(ctx, t, f.runs, watchRunID,
		f.token(f.app, watchIssuer, "t2", watchRunID))
	absent := watchErr(ctx, t, f.runs, watchAbsentRunID,
		f.token(f.app, watchIssuer, "t2", watchAbsentRunID))
	if connect.CodeOf(otherTenant) != connect.CodeNotFound {
		t.Fatalf("other tenant code = %v, want NotFound (err: %v)", connect.CodeOf(otherTenant), otherTenant)
	}
	requireWatchErrorIdentical(t, "other tenant vs absent", otherTenant, absent)

	otherIssuer := watchErr(ctx, t, f.runsB, watchRunID,
		f.token(f.appB, watchOtherIssuer, watchTenantID, watchRunID))
	absentB := watchErr(ctx, t, f.runsB, watchAbsentRunID,
		f.token(f.appB, watchOtherIssuer, watchTenantID, watchAbsentRunID))
	if connect.CodeOf(otherIssuer) != connect.CodeNotFound {
		t.Fatalf("other issuer code = %v, want NotFound (err: %v)", connect.CodeOf(otherIssuer), otherIssuer)
	}
	requireWatchErrorIdentical(t, "other issuer vs absent", otherIssuer, absentB)

	mismatch := watchErr(ctx, t, f.runs, watchRunID,
		f.token(f.app, watchIssuer, watchTenantID, "r2"))
	absentOwn := watchErr(ctx, t, f.runs, watchAbsentRunID,
		f.token(f.app, watchIssuer, watchTenantID, watchAbsentRunID))
	if connect.CodeOf(mismatch) != connect.CodeNotFound {
		t.Fatalf("run mismatch code = %v, want NotFound (err: %v)", connect.CodeOf(mismatch), mismatch)
	}
	requireWatchErrorIdentical(t, "token run mismatch vs absent", mismatch, absentOwn)
}

func TestWatchEventTenantMismatchRefused(t *testing.T) {
	t.Parallel()
	f := newWatchFixture(t, watchFixtureOpts{secondIssuer: true})
	f.seedRun(watchIssuer, watchTenantID, watchRunID)
	// The record says the token's tenant owns the run, but an event arrives
	// stamped with another tenant key. Nothing from it may be sent.
	f.publish(tenancy.KeyFor(watchOtherIssuer, watchTenantID), watchRunID, events.RunStarted)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := watchErr(ctx, t, f.runs, watchRunID,
		f.token(f.app, watchIssuer, watchTenantID, watchRunID))
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (err: %v)", connect.CodeOf(err), err)
	}
}

func TestWatchJTIReuseRefused(t *testing.T) {
	t.Parallel()
	f := newWatchFixture(t, watchFixtureOpts{})
	f.seedRun(watchIssuer, watchTenantID, watchRunID, events.RunStarted, events.RunFinished)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	raw := f.token(f.app, watchIssuer, watchTenantID, watchRunID)
	got, err := watchEvents(ctx, f.runs, watchRunID, raw)
	if err != nil {
		t.Fatalf("first WatchRun: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("first WatchRun delivered %d events, want 2", len(got))
	}
	reused := watchErr(ctx, t, f.runs, watchRunID, raw)
	if connect.CodeOf(reused) != connect.CodeUnauthenticated {
		t.Fatalf("reused jti code = %v, want Unauthenticated (err: %v)", connect.CodeOf(reused), reused)
	}
	fresh, err := watchEvents(ctx, f.runs, watchRunID, f.token(f.app, watchIssuer, watchTenantID, watchRunID))
	if err != nil || len(fresh) != 2 {
		t.Fatalf("fresh token = %d events, err %v; want 2 and no error", len(fresh), err)
	}
}

type watchClock struct {
	mu sync.Mutex
	t  time.Time
}

func newWatchClock(t time.Time) *watchClock { return &watchClock{t: t} }

func (c *watchClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *watchClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func TestWatchExpiredAtOpenRefused(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := newWatchClock(base)
	f := newWatchFixture(t, watchFixtureOpts{clock: clock.Now})
	f.seedRun(watchIssuer, watchTenantID, watchRunID, events.RunStarted, events.RunFinished)

	raw := f.signWatch(f.app, watchIssuer, watchTenantID, watchRunID,
		base.Add(-121*time.Second).Unix(), base.Add(-61*time.Second).Unix())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := watchErr(ctx, t, f.runs, watchRunID, raw)
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expired token code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
	}
}

func TestWatchStreamOutlivesExp(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second)
	clock := newWatchClock(base)
	f := newWatchFixture(t, watchFixtureOpts{clock: clock.Now})
	tk := f.seedRun(watchIssuer, watchTenantID, watchRunID, events.RunStarted)

	raw := f.signWatch(f.app, watchIssuer, watchTenantID, watchRunID,
		base.Unix(), base.Add(60*time.Second).Unix())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := f.runs.WatchRun(ctx, watchReq(watchRunID, raw))
	if err != nil {
		t.Fatalf("WatchRun: %v", err)
	}
	if !stream.Receive() {
		t.Fatalf("first event: %v", stream.Err())
	}
	got := []*v1.RunEvent{stream.Msg()}
	if got[0].GetSeq() != 1 || got[0].GetType() != "RUN_STARTED" {
		t.Fatalf("first event = seq %d type %q, want seq 1 RUN_STARTED", got[0].GetSeq(), got[0].GetType())
	}

	// Move the gateway's clock far past the token's exp and the leeway; the
	// stream was opened in time and must keep delivering events.
	clock.Advance(2 * time.Hour)
	f.publish(tk, watchRunID, events.TextMessageContent, events.RunFinished)
	for stream.Receive() {
		got = append(got, stream.Msg())
	}
	if err := stream.Err(); err != nil {
		t.Fatalf("stream after exp: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("stream delivered %d events, want 3", len(got))
	}
	if got[1].GetSeq() != 2 || got[2].GetSeq() != 3 {
		t.Fatalf("seqs = %v, want [1 2 3]", seqsOf(got))
	}
	if got[1].GetType() != "TEXT_MESSAGE_CONTENT" || got[2].GetType() != "RUN_FINISHED" {
		t.Fatalf("types = %q/%q, want TEXT_MESSAGE_CONTENT/RUN_FINISHED", got[1].GetType(), got[2].GetType())
	}
}
