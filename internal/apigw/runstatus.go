package apigw

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/types/known/timestamppb"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// statusReadTimeout bounds GetRunStatus's record and event reads.
const statusReadTimeout = 5 * time.Second

// GetRunStatus answers a run's state to the app that owns it (contract §17):
// running, awaiting_approval, held (with held_until), ended or unknown, and
// nothing else. The caller is authenticated by its service credential alone:
// the issuer is the one whose pinned client certificate the mTLS connection
// presented (§2.2), and the tenant comes from the request. A run of another
// issuer or tenant answers not_found, byte-identical to an absent run.
func (a *api) GetRunStatus(
	ctx context.Context,
	req *connect.Request[v1.GetRunStatusRequest],
) (*connect.Response[v1.GetRunStatusResponse], error) {
	if a.app == nil {
		return nil, unauthenticated("App is not configured")
	}
	issuers, err := a.statusIssuers(ctx)
	if err != nil {
		return nil, err
	}
	runID := req.Msg.GetRunId()
	if !natsx.ValidID(runID) {
		return nil, invalidArgument("run id")
	}
	tenant := req.Msg.GetTenant()
	if !natsx.ValidID(tenant) {
		return nil, invalidArgument("tenant")
	}
	records, err := a.runRecordStore(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("read the run's record"))
	}
	rctx, cancel := context.WithTimeout(ctx, statusReadTimeout)
	defer cancel()
	for _, iss := range issuers {
		tk := tenancy.KeyFor(iss, tenant)
		rec, err := records.Get(rctx, tk, runID)
		switch {
		case err == nil:
			if rec.TenantKey != tk || rec.IssuerKey != tenancy.IssuerKeyFor(iss) {
				continue
			}
			return connect.NewResponse(runStatusOf(rec)), nil
		case errors.Is(err, runrecord.ErrNotFound):
			// An owned run whose record is gone (aged out, or a run started
			// before records existed) is unknown; only its own events prove
			// ownership, and another tenant key's events never do.
			owner, oerr := a.eventsOwner(rctx, runID)
			if oerr != nil {
				return nil, connect.NewError(connect.CodeUnavailable, errors.New("read the run's events"))
			}
			if owner == tk {
				return connect.NewResponse(&v1.GetRunStatusResponse{State: v1.GetRunStatusResponse_STATE_UNKNOWN}), nil
			}
		default:
			if errors.Is(err, runrecord.ErrInvalidRecord) {
				return connect.NewResponse(&v1.GetRunStatusResponse{State: v1.GetRunStatusResponse_STATE_UNKNOWN}), nil
			}
			return nil, connect.NewError(connect.CodeUnavailable, errors.New("read the run's record"))
		}
	}
	return nil, runNotFound()
}

// runStatusOf maps a run record to the answer: no seq, no content, no id.
func runStatusOf(rec runrecord.Record) *v1.GetRunStatusResponse {
	switch rec.State {
	case runrecord.StateRunning:
		if rec.PendingApproval != "" {
			return &v1.GetRunStatusResponse{State: v1.GetRunStatusResponse_STATE_AWAITING_APPROVAL}
		}
		return &v1.GetRunStatusResponse{State: v1.GetRunStatusResponse_STATE_RUNNING}
	case runrecord.StateHeld:
		out := &v1.GetRunStatusResponse{State: v1.GetRunStatusResponse_STATE_HELD}
		if rec.HeldUntil > 0 {
			out.HeldUntil = timestamppb.New(time.Unix(rec.HeldUntil, 0))
		}
		return out
	case runrecord.StateFinished, runrecord.StateCancelled:
		return &v1.GetRunStatusResponse{State: v1.GetRunStatusResponse_STATE_ENDED}
	default:
		return &v1.GetRunStatusResponse{State: v1.GetRunStatusResponse_STATE_UNKNOWN}
	}
}

// statusIssuers names the issuers the caller's mTLS client certificate
// authenticates: every entry pinned to the presented certificate, each
// re-checked against the authoritative registry entry. Only when no entry is
// pinned to it, a development entry without a pin (refused at load in
// production) is accepted. No match is unauthenticated.
func (a *api) statusIssuers(ctx context.Context) ([]string, error) {
	presented := ""
	if state, _ := ctx.Value(peerTLSKey{}).(*tls.ConnectionState); state != nil && len(state.PeerCertificates) > 0 {
		sum := sha256.Sum256(state.PeerCertificates[0].Raw)
		presented = hex.EncodeToString(sum[:])
	}
	var pinned, unpinned []string
	for _, iss := range a.app.Issuers() {
		pin := strings.ToLower(strings.ReplaceAll(iss.ClientCertSHA256, ":", ""))
		switch {
		case pin == "":
			unpinned = append(unpinned, iss.Iss)
		case presented != "" && pin == presented:
			pinned = append(pinned, iss.Iss)
		}
	}
	candidates := pinned
	if len(candidates) == 0 {
		candidates = unpinned
	}
	var out []string
	for _, iss := range candidates {
		if err := requireIssuerCert(ctx, iss, a.app); err != nil {
			if connect.CodeOf(err) == connect.CodeUnavailable {
				return nil, err
			}
			continue
		}
		out = append(out, iss)
	}
	if len(out) == 0 {
		return nil, unauthenticated("App's client certificate was refused")
	}
	return out, nil
}

// eventsOwner returns the tenant key of the run's newest event, or the zero
// key when the run has none.
func (a *api) eventsOwner(ctx context.Context, runID string) (tenancy.Key, error) {
	if a.js == nil {
		return tenancy.Key{}, nil
	}
	tk, err := a.runTenant(ctx, runID)
	if err != nil {
		if connect.CodeOf(err) == connect.CodeNotFound {
			return tenancy.Key{}, nil
		}
		return tenancy.Key{}, err
	}
	return tk, nil
}

// errEventsExpired is WatchRun's answer when the events a caller asks for are
// past retention (§17): out_of_range, events_expired, never an empty stream.
func errEventsExpired() error {
	return connect.NewError(connect.CodeOutOfRange, errors.New("events_expired: the run's events are past retention"))
}

// firstRetainedSeq returns the stream sequence of the run's oldest retained
// event, or 0 when none is retained.
func firstRetainedSeq(ctx context.Context, js jetstream.JetStream, runID string) (uint64, error) {
	stream, err := js.Stream(ctx, natsx.StreamRunEvents)
	if err != nil {
		return 0, err
	}
	msg, err := stream.GetMsg(ctx, 1, jetstream.WithGetMsgSubject(events.Subject(runID)))
	if err != nil {
		if errors.Is(err, jetstream.ErrMsgNotFound) || errors.Is(err, nats.ErrMsgNotFound) {
			return 0, nil
		}
		return 0, err
	}
	return msg.Sequence, nil
}

// watchExpired decides whether a WatchRun would miss events: an after_seq older
// than the run's oldest retained event, or an ended or held run with no event
// left at all.
func watchExpired(ctx context.Context, js jetstream.JetStream, runID string, afterSeq uint64, rec runrecord.Record) (bool, error) {
	first, err := firstRetainedSeq(ctx, js, runID)
	if err != nil {
		return false, err
	}
	if first == 0 {
		if afterSeq > 0 {
			return true, nil
		}
		switch rec.State {
		case runrecord.StateFinished, runrecord.StateCancelled, runrecord.StateHeld:
			return true, nil
		}
		return false, nil
	}
	return afterSeq > 0 && afterSeq < first, nil
}

// watchDeadline is when an open WatchRun stream closes at the latest (§17,
// WR2-5): held_until for a held run, the run's maximum end otherwise; zero when
// the record predates both.
func watchDeadline(rec runrecord.Record) time.Time {
	if rec.State == runrecord.StateHeld && rec.HeldUntil > 0 {
		return time.Unix(rec.HeldUntil, 0)
	}
	if rec.MaxEnd > 0 {
		return time.Unix(rec.MaxEnd, 0)
	}
	return time.Time{}
}
