package apigw_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// putStatusRun writes one run record of iss/tenant in the given state.
func (f *watchFixture) putStatusRun(iss, tenant, runID string, mutate func(*runrecord.Record)) tenancy.Key {
	f.t.Helper()
	tk := tenancy.KeyFor(iss, tenant)
	rec := runrecord.Record{
		TenantKey: tk,
		IssuerKey: tenancy.IssuerKeyFor(iss),
		AT:        appauth.InternalThreadID(iss, "thr_1"),
		MJTI:      "mjti_" + runID,
		State:     runrecord.StateRunning,
		MaxEnd:    time.Now().Add(time.Hour).Unix(),
	}
	if mutate != nil {
		mutate(&rec)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := f.records.Put(ctx, runID, rec); err != nil {
		f.t.Fatalf("runrecord.Put: %v", err)
	}
	return tk
}

func statusReq(tenant, runID string) *connect.Request[v1.GetRunStatusRequest] {
	return connect.NewRequest(&v1.GetRunStatusRequest{Tenant: tenant, RunId: runID})
}

// TestGetRunStatus answers each state of an owned run (SIG-5): running,
// awaiting_approval, held with held_until, ended (finished and cancelled),
// and unknown for an owned run whose record is gone. Another tenant key's run
// is NotFound like an absent one, and the answer has no member beyond state
// and held_until.
func TestGetRunStatus(t *testing.T) {
	t.Parallel()
	f := newWatchFixture(t, watchFixtureOpts{secondIssuer: true})
	heldUntil := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	f.putStatusRun(watchIssuer, watchTenantID, "run-running", nil)
	f.putStatusRun(watchIssuer, watchTenantID, "run-awaiting", func(r *runrecord.Record) { r.PendingApproval = "aw_1" })
	f.putStatusRun(watchIssuer, watchTenantID, "run-held", func(r *runrecord.Record) {
		r.State = runrecord.StateHeld
		r.PendingApproval = "aw_1"
		r.HeldUntil = heldUntil.Unix()
	})
	f.putStatusRun(watchIssuer, watchTenantID, "run-finished", func(r *runrecord.Record) { r.State = runrecord.StateFinished })
	f.putStatusRun(watchIssuer, watchTenantID, "run-cancelled", func(r *runrecord.Record) {
		r.State = runrecord.StateCancelled
		r.StopReason = "stopped_by_app"
	})
	// An owned run with events but no record (aged out): unknown.
	f.publish(tenancy.KeyFor(watchIssuer, watchTenantID), "run-norecord", events.RunStarted)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, tc := range []struct {
		run  string
		want v1.GetRunStatusResponse_State
	}{
		{"run-running", v1.GetRunStatusResponse_STATE_RUNNING},
		{"run-awaiting", v1.GetRunStatusResponse_STATE_AWAITING_APPROVAL},
		{"run-held", v1.GetRunStatusResponse_STATE_HELD},
		{"run-finished", v1.GetRunStatusResponse_STATE_ENDED},
		{"run-cancelled", v1.GetRunStatusResponse_STATE_ENDED},
		{"run-norecord", v1.GetRunStatusResponse_STATE_UNKNOWN},
	} {
		res, err := f.runs.GetRunStatus(ctx, statusReq(watchTenantID, tc.run))
		if err != nil {
			t.Fatalf("%s: GetRunStatus: %v", tc.run, err)
		}
		if res.Msg.GetState() != tc.want {
			t.Errorf("%s: state = %v, want %v", tc.run, res.Msg.GetState(), tc.want)
		}
		if tc.want == v1.GetRunStatusResponse_STATE_HELD {
			if !res.Msg.GetHeldUntil().AsTime().Equal(heldUntil) {
				t.Errorf("held_until = %v, want %v", res.Msg.GetHeldUntil().AsTime(), heldUntil)
			}
		} else if res.Msg.GetHeldUntil() != nil {
			t.Errorf("%s: held_until set on a run that is not held", tc.run)
		}
		// No member beyond state and held_until: no seq, no content, no id.
		res.Msg.ProtoReflect().Range(func(fd protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
			if name := string(fd.Name()); name != "state" && name != "held_until" {
				t.Errorf("%s: answer carries %s", tc.run, name)
			}
			return true
		})
	}
	fields := (&v1.GetRunStatusResponse{}).ProtoReflect().Descriptor().Fields()
	if fields.Len() != 2 || fields.ByName("state") == nil || fields.ByName("held_until") == nil {
		t.Fatalf("GetRunStatusResponse has %d fields, want exactly state and held_until", fields.Len())
	}

	// Another tenant key's run (same raw tenant, other issuer) is NotFound.
	f.putStatusRun(watchOtherIssuer, watchTenantID, "run-other-issuer", nil)
	_, err := f.runs.GetRunStatus(ctx, statusReq(watchTenantID, "run-other-issuer"))
	_, absent := f.runs.GetRunStatus(ctx, statusReq(watchTenantID, watchAbsentRunID))
	requireWatchErrorIdentical(t, "other issuer's run", err, absent)
	if connect.CodeOf(absent) != connect.CodeNotFound {
		t.Fatalf("absent run: %v, want NotFound", absent)
	}
	// The owner sees it.
	if res, err := f.runsB.GetRunStatus(ctx, statusReq(watchTenantID, "run-other-issuer")); err != nil ||
		res.Msg.GetState() != v1.GetRunStatusResponse_STATE_RUNNING {
		t.Fatalf("owner's GetRunStatus = %v, %v", res, err)
	}
}

// TestGetRunStatusRequiresIssuerCert refuses a caller without the issuer's
// pinned client certificate (§2.2): no certificate, or another one.
func TestGetRunStatusRequiresIssuerCert(t *testing.T) {
	t.Parallel()
	f := newWatchFixture(t, watchFixtureOpts{})
	f.putStatusRun(watchIssuer, watchTenantID, "run-cert", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	noCert := agentruntimev1connect.NewRunServiceClient(f.srv.Client(), f.srv.URL)
	if _, err := noCert.GetRunStatus(ctx, statusReq(watchTenantID, "run-cert")); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("without a certificate: %v, want Unauthenticated", err)
	}
	other := agentruntimev1connect.NewRunServiceClient(clientWithCert(t, f.srv, approvalClientCert(t, "stranger")), f.srv.URL)
	if _, err := other.GetRunStatus(ctx, statusReq(watchTenantID, "run-cert")); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("with another certificate: %v, want Unauthenticated", err)
	}
	if res, err := f.runs.GetRunStatus(ctx, statusReq(watchTenantID, "run-cert")); err != nil ||
		res.Msg.GetState() != v1.GetRunStatusResponse_STATE_RUNNING {
		t.Fatalf("with the pinned certificate: %v, %v", res, err)
	}

	// POST only: a GET of the side-effect-free method is refused.
	hc := clientWithCert(t, f.srv, f.cert)
	getReq, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		f.srv.URL+agentruntimev1connect.RunServiceGetRunStatusProcedure+"?encoding=json&message=%7B%7D", nil)
	res, err := hc.Do(getReq)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", res.StatusCode)
	}
}

// TestGetRunStatusForeignIdenticalToAbsent proves another tenant's run and
// another issuer's run answer exactly the bytes an absent run does.
func TestGetRunStatusForeignIdenticalToAbsent(t *testing.T) {
	t.Parallel()
	f := newWatchFixture(t, watchFixtureOpts{secondIssuer: true})
	f.putStatusRun(watchIssuer, "other-tenant", "run-foreign-tenant", nil)
	f.putStatusRun(watchOtherIssuer, watchTenantID, "run-foreign-issuer", nil)
	f.publish(tenancy.KeyFor(watchOtherIssuer, watchTenantID), "run-foreign-events", events.RunStarted)

	hc := clientWithCert(t, f.srv, f.cert)
	post := func(run string) (int, []byte) {
		body, err := proto.Marshal(&v1.GetRunStatusRequest{Tenant: watchTenantID, RunId: run})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, f.srv.URL+agentruntimev1connect.RunServiceGetRunStatusProcedure, bytes.NewReader(body))
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		req.Header.Set("Content-Type", "application/proto")
		res, err := hc.Do(req)
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		defer func() { _ = res.Body.Close() }()
		raw, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		return res.StatusCode, raw
	}
	absentCode, absentBody := post(watchAbsentRunID)
	if absentCode != http.StatusNotFound {
		t.Fatalf("absent run status = %d, want 404", absentCode)
	}
	for _, run := range []string{"run-foreign-tenant", "run-foreign-issuer", "run-foreign-events"} {
		code, body := post(run)
		if code != absentCode || !bytes.Equal(body, absentBody) {
			t.Fatalf("%s: %d %q, want byte-identical to absent %d %q", run, code, body, absentCode, absentBody)
		}
	}
}
