package apigw

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// Control API limits. A reason is required and is shown to the model and the
// user, so it is bounded; a stop may last at most thirty days.
const (
	maxReasonChars = 200
	maxStopSeconds = 30 * 24 * 60 * 60
)

// opsSwitchMoved is the one answer the app package's Stop, Resume and List
// give. The operator switches moved behind ops.v1.SwitchService (security
// review S-2): its callers are pinned operators, so a run token's roles —
// platform_admin and admin included, mintable by whichever app signs the
// token — no longer authorise a switch. No app-signed credential can reach,
// lift or override an operator's switch; the app's own self-stop
// (ApplyAppControl, §10) is unchanged and stays app-scoped.
func opsSwitchMoved() error {
	return connect.NewError(connect.CodePermissionDenied,
		errors.New("operator switches moved to laenenai.agentruntime.ops.v1.SwitchService"))
}

// controlRole is the scope a caller holds. Every switch caller is an
// operator: the scope comes from the gateway's operator registry, never
// from a request field or a token claim.
type controlRole int

const (
	controlRoleNone controlRole = iota
	controlRolePlatform
	controlRoleTenant
)

// controlCaller is the authenticated identity of one switch request, derived
// from the pinned operator the auth middleware verified: the operator's
// configured scope (platform, or a set of issuer-qualified tenants) and its
// configured name. The switch bodies take this one type, so the scope rules
// have a single implementation.
type controlCaller struct {
	role   controlRole
	scopes []OperatorTenant
	user   string
}

// authorize permits a platform operator any scope, and a tenant operator
// only the (issuer, tenant) pairs its registry entry pins: the request must
// name the entry's issuer as well as its tenant, and that issuer must be one
// the gateway trusts, so two issuers that mint the same tenant id never meet
// (C-1). A global scope is never a tenant operator's. Every tenant-operator
// refusal is one message: which check failed is not the caller's to learn.
func (a *api) authorize(c controlCaller, issuer, tenant string) error {
	switch c.role {
	case controlRolePlatform:
		return nil
	case controlRoleTenant:
		if tenant == "" || !a.issuerKnown(issuer) ||
			!slices.ContainsFunc(c.scopes, func(s OperatorTenant) bool {
				return s.Issuer == issuer && s.Tenant == tenant
			}) {
			return permissionDenied("a tenant-scoped operator may only manage its own tenants' switches")
		}
		return nil
	default:
		return permissionDenied("a control role is required")
	}
}

// issuerKnown reports whether iss names an app this gateway trusts: the
// run-token verifier's issuer (the dev/lite app) or one in the App registry.
func (a *api) issuerKnown(iss string) bool {
	if iss == "" {
		return false
	}
	if a.liteIssuer != "" && iss == a.liteIssuer {
		return true
	}
	if a.app == nil {
		return false
	}
	_, ok := a.app.Lookup(iss)
	return ok
}

// tenantKeyFor resolves a tenant scope to the key the switch is stored under.
// A tenant target must name the issuer it belongs to, and that issuer must be
// one this gateway trusts; deriving an address from a guess would make an
// operator's stop silently miss.
func (a *api) tenantKeyFor(tenant, issuer string) (tenancy.Key, error) {
	if tenant == "" {
		return tenancy.Key{}, nil
	}
	if !natsx.ValidID(tenant) {
		return tenancy.Key{}, invalidArgument("tenant")
	}
	if issuer == "" {
		return tenancy.Key{}, controlInvalid("issuer is required for a tenant target")
	}
	if !a.issuerKnown(issuer) {
		return tenancy.Key{}, controlInvalid("unknown issuer")
	}
	return tenancy.KeyFor(issuer, tenant), nil
}

// Stop is closed (S-2): the operator switches live behind
// laenenai.agentruntime.ops.v1.SwitchService, whose callers are pinned
// operators. No run-token role authorises this call, so every authenticated
// caller gets the one answer that names where the switches went. The RPC
// stays in the contract until the API v1 restructure removes it.
func (a *api) Stop(
	_ context.Context,
	_ *connect.Request[v1.StopRequest],
) (*connect.Response[v1.StopResponse], error) {
	return nil, opsSwitchMoved()
}

// stopSwitch validates one stop for the authenticated operator c, writes it
// to the control store and publishes its audit record. SwitchService/Stop is
// its one caller.
func (a *api) stopSwitch(ctx context.Context, c controlCaller, rawKind, rawName, tenant, issuer, reason string, seconds int64) error {
	if err := a.authorize(c, issuer, tenant); err != nil {
		return err
	}
	kind, name, tenantKey, key, err := a.controlTarget(rawKind, rawName, tenant, issuer)
	if err != nil {
		return err
	}
	if strings.TrimSpace(reason) == "" {
		return controlInvalid("reason is required")
	}
	if utf8.RuneCountInString(reason) > maxReasonChars {
		return controlInvalid("reason must be at most 200 characters")
	}
	if seconds < 0 || seconds > maxStopSeconds {
		return controlInvalid("duration must be between 0 and 30 days")
	}

	kv, err := a.controlKV(ctx)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	var until *time.Time
	if seconds > 0 {
		u := now.Add(time.Duration(seconds) * time.Second)
		until = &u
	}
	previous := previousReason(ctx, kv, key)
	data, err := json.Marshal(controls.Switch{
		State:  "stopped",
		Reason: reason,
		By:     c.user,
		At:     now,
		Until:  until,
	})
	if err != nil {
		return connect.NewError(connect.CodeInternal, errors.New("encode the switch"))
	}
	revision, err := kv.Put(ctx, key, data)
	if err != nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("write the switch"))
	}

	rec := audit.ControlRecord{
		Schema:         audit.ControlSchema,
		Action:         audit.ActionStop,
		Kind:           string(kind),
		Name:           name,
		TenantKey:      tenantKey,
		Reason:         reason,
		By:             c.user,
		At:             now,
		Until:          until,
		PreviousReason: previous,
	}
	if err := audit.PublishControl(ctx, a.js, rec, revision); err != nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("publish the control audit record"))
	}
	return nil
}

// Resume is closed (S-2), exactly like Stop: no run-token role can remove a
// switch an operator set.
func (a *api) Resume(
	_ context.Context,
	_ *connect.Request[v1.ResumeRequest],
) (*connect.Response[v1.ResumeResponse], error) {
	return nil, opsSwitchMoved()
}

// resumeSwitch removes one switch for the authenticated operator c, then
// publishes its audit record. SwitchService/Resume is its one caller.
func (a *api) resumeSwitch(ctx context.Context, c controlCaller, rawKind, rawName, tenant, issuer string) error {
	if err := a.authorize(c, issuer, tenant); err != nil {
		return err
	}
	kind, name, tenantKey, key, err := a.controlTarget(rawKind, rawName, tenant, issuer)
	if err != nil {
		return err
	}

	kv, err := a.controlKV(ctx)
	if err != nil {
		return err
	}
	previous := previousReason(ctx, kv, key)
	if err := kv.Delete(ctx, key); err != nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("delete the switch"))
	}
	// The delete marker carries the revision the audit record is keyed by.
	revision, err := deletedRevision(ctx, kv, key)
	if err != nil {
		return connect.NewError(connect.CodeInternal, errors.New("read the deleted switch's revision"))
	}

	now := time.Now().UTC()
	rec := audit.ControlRecord{
		Schema:         audit.ControlSchema,
		Action:         audit.ActionResume,
		Kind:           string(kind),
		Name:           name,
		TenantKey:      tenantKey,
		By:             c.user,
		At:             now,
		PreviousReason: previous,
	}
	if err := audit.PublishControl(ctx, a.js, rec, revision); err != nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("publish the control audit record"))
	}
	return nil
}

// ApplyAppControl applies one app-signed control command (§10). Every app
// command requires the issuer's pinned client certificate and a verified
// app-control+jwt; there is no role-based path. Stop and resume records are
// written under the command's tenant key and the target must belong to that
// tenant. Erasure and close actions arrive in later phases and write nothing.
func (a *api) ApplyAppControl(
	ctx context.Context,
	req *connect.Request[v1.ApplyAppControlRequest],
) (*connect.Response[v1.ApplyAppControlResponse], error) {
	if a.app == nil {
		return nil, unauthenticated("App is not configured")
	}
	raw := req.Msg.GetCommand()
	if raw == "" {
		return nil, unauthenticated("an app control command is required")
	}
	cmd, err := a.app.VerifyControl(ctx, raw, time.Now(), a.replay)
	if err != nil {
		return nil, appAuthError(err, "the control command was refused")
	}
	if err := requireIssuerCert(ctx, cmd.Iss, a.app); err != nil {
		return nil, err
	}
	if !natsx.ValidID(cmd.Tenant) {
		return nil, unauthenticated("the control command was refused")
	}
	switch cmd.Action {
	case "stop", "resume":
	case "cancel_run":
	case "end_thread":
	case "shred", "erase_subject", "disconnect", "offboard_tenant":
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("control action is not implemented"))
	default:
		return nil, invalidArgument("action")
	}

	tenantKey := tenancy.KeyFor(cmd.Iss, cmd.Tenant)
	if err := a.authorizeControlTarget(ctx, tenantKey, cmd); err != nil {
		return nil, err
	}
	if cmd.Action == "cancel_run" {
		return a.applyCancel(ctx, tenantKey, cmd)
	}
	if cmd.Action == "end_thread" {
		return a.applyEndThread(ctx, tenantKey, cmd)
	}
	store, err := a.controlRecordStore(ctx)
	if err != nil {
		return nil, err
	}
	applyCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	at := time.Now().UTC()
	result, stored, err := store.ApplyStop(applyCtx, tenantKey, cmd, at)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("apply the control command"))
	}
	out := v1.ApplyAppControlResponse_RESULT_STALE
	switch result {
	case appcontrols.Applied:
		out = v1.ApplyAppControlResponse_RESULT_APPLIED
	case appcontrols.Repeat:
		// A same-seq retry answers STALE outward but finishes the audit step.
	case appcontrols.Stale:
		return connect.NewResponse(&v1.ApplyAppControlResponse{Result: out}), nil
	default:
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("apply the control command"))
	}
	var action string
	switch stored.State {
	case appcontrols.StateStopped:
		action = audit.ActionStop
	case appcontrols.StateResumed:
		action = audit.ActionResume
	default:
		slog.Warn("apigw: stored app control has unknown state", "jti", cmd.JTI)
		return connect.NewResponse(&v1.ApplyAppControlResponse{Result: out}), nil
	}
	stopKey, err := appcontrols.StopKeyForCommand(tenantKey, cmd)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("apply the control command"))
	}
	_, kind, name, hash, space, ok := appcontrols.ParseStopKey(stopKey)
	if !ok {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("apply the control command"))
	}
	if kind == "tenant" {
		// The tenant stop key is scoped by tenant key and has no name segment;
		// the signed command's tenant is the target's external id.
		name = cmd.Tenant
	}
	decided := time.Unix(stored.Decided, 0).UTC()
	var until *time.Time
	if stored.State == appcontrols.StateStopped && stored.DurationSeconds > 0 {
		u := decided.Add(time.Duration(stored.DurationSeconds) * time.Second)
		until = &u
	}
	rec := audit.ControlRecord{
		Schema:      audit.ControlSchema,
		Action:      action,
		Kind:        kind,
		Name:        name,
		Hash:        hash,
		Space:       space,
		TenantKey:   tenantKey,
		Reason:      stored.Reason,
		By:          "app:" + cmd.Iss,
		At:          decided,
		Until:       until,
		CausationID: cmd.JTI,
	}
	if err := audit.PublishAppControl(ctx, a.js, rec, stopKey, stored.Seq); err != nil {
		// The switch is already written. An audit failure never changes the
		// answer: APPLIED for a new command, STALE for a same-seq retry. Never
		// log the tenant key or reason here.
		slog.Warn("apigw: publish the app control audit record", "action", cmd.Action, "jti", cmd.JTI, "error", err)
	}
	return connect.NewResponse(&v1.ApplyAppControlResponse{Result: out}), nil
}

// applyCancel routes cancel_run to the durable Restate service AppControl/Cancel
// as a request-response call. There is no idempotency key: the CAS cancel
// record decides applied vs stale (R2-2). Restate unavailable or a timeout
// answers Unavailable, never applied.
func (a *api) applyCancel(ctx context.Context, tenantKey tenancy.Key, cmd appauth.ControlCommand) (*connect.Response[v1.ApplyAppControlResponse], error) {
	if a.sender == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("the control service is unavailable"))
	}
	at := appauth.InternalThreadID(cmd.Iss, cmd.Target.ID)
	if !natsx.ValidID(at) {
		return nil, invalidArgument("thread id")
	}
	callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var result appcontrols.Result
	if err := a.sender.Call(callCtx, "AppControl", "", "Cancel", agent.CancelInput{
		TK:      tenantKey,
		AT:      at,
		MJTI:    cmd.Target.MJTI,
		Command: cmd,
	}, &result); err != nil {
		return nil, controlHandlerError(err)
	}
	out := v1.ApplyAppControlResponse_RESULT_STALE
	switch result {
	case appcontrols.Applied:
		out = v1.ApplyAppControlResponse_RESULT_APPLIED
	case appcontrols.Stale:
	default:
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("apply the control command"))
	}
	return connect.NewResponse(&v1.ApplyAppControlResponse{Result: out}), nil
}

// applyEndThread routes end_thread to the durable Restate service
// AppControl/EndThread, which writes the permanent tombstone and cancels the
// thread's running and held runs. Restate unavailable or a timeout answers
// Unavailable, never applied.
func (a *api) applyEndThread(ctx context.Context, tenantKey tenancy.Key, cmd appauth.ControlCommand) (*connect.Response[v1.ApplyAppControlResponse], error) {
	if a.sender == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("the control service is unavailable"))
	}
	at := appauth.InternalThreadID(cmd.Iss, cmd.Target.ID)
	if !natsx.ValidID(at) {
		return nil, invalidArgument("thread id")
	}
	callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var result appcontrols.Result
	if err := a.sender.Call(callCtx, "AppControl", "", "EndThread", agent.EndThreadInput{
		TK:      tenantKey,
		AT:      at,
		Command: cmd,
	}, &result); err != nil {
		return nil, controlHandlerError(err)
	}
	out := v1.ApplyAppControlResponse_RESULT_STALE
	switch result {
	case appcontrols.Applied:
		out = v1.ApplyAppControlResponse_RESULT_APPLIED
	case appcontrols.Stale:
	default:
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("apply the control command"))
	}
	return connect.NewResponse(&v1.ApplyAppControlResponse{Result: out}), nil
}

// controlHandlerError maps an AppControl ingress failure onto a Connect code
// without forwarding the ingress body. A bad request (bad ids) is the caller's
// InvalidArgument; a conflict or permanent record error is FailedPrecondition so
// an app's outbox does not retry forever. Transport failures and timeouts stay
// Unavailable.
func controlHandlerError(err error) error {
	var httpErr *restatex.HTTPError
	if errors.As(err, &httpErr) {
		switch httpErr.Status {
		case http.StatusBadRequest:
			return connect.NewError(connect.CodeInvalidArgument, errors.New("the control command was refused"))
		case http.StatusConflict, http.StatusUnprocessableEntity:
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("the control command cannot be applied"))
		}
	}
	if terminal := restate.AsTerminalError(err); terminal != nil {
		switch int(terminal.Code()) {
		case http.StatusBadRequest:
			return connect.NewError(connect.CodeInvalidArgument, errors.New("the control command was refused"))
		case http.StatusConflict, http.StatusUnprocessableEntity:
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("the control command cannot be applied"))
		}
	}
	return connect.NewError(connect.CodeUnavailable, errors.New("apply the control command"))
}

// controlRecordStore opens the app-control record store for one request.
func (a *api) controlRecordStore(ctx context.Context) (*appcontrols.Store, error) {
	if a.js == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("the controls store is unavailable"))
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	store, err := appcontrols.Open(cctx, a.js)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("the controls store is unavailable"))
	}
	return store, nil
}

// authorizeControlTarget checks that a thread, run or space target belongs to
// the command's tenant key and that a thread or run target's space matches the
// thread's current settings. A thread target's ownership, and the thread of a
// run target that names a space, is read from the ThreadIndex; when the
// thread's settings have expired the space is not checked. Other target kinds are tenant-key scoped by their
// key alone; an unknown space id is accepted.
func (a *api) authorizeControlTarget(ctx context.Context, tk tenancy.Key, cmd appauth.ControlCommand) error {
	switch cmd.Target.Kind {
	case "thread":
		at := appauth.InternalThreadID(cmd.Iss, cmd.Target.ID)
		// Ownership comes from the ThreadIndex, which never expires. The
		// Thread object's settings are cleared after threadStateTTL of
		// idleness; relying on them alone would answer not found for an idle
		// thread, so end_thread would write no tombstone and a later replay
		// could revive the thread.
		if err := a.controlThreadOwner(ctx, at, cmd.Tenant, func(owner agent.ThreadOwner) bool {
			return owner.Thread == cmd.Target.ID
		}); err != nil {
			return err
		}
		settings, found, err := a.controlThreadSettingsIfPresent(ctx, tk, at)
		if err != nil {
			return err
		}
		if !found {
			// The thread's state expired: the index proved ownership and the
			// space cannot be checked (space is not part of thread identity,
			// erratum E-4).
			return nil
		}
		if settings.Iss != cmd.Iss || settings.Tenant != cmd.Tenant || settings.Thread != cmd.Target.ID {
			return controlTargetNotFound()
		}
		if cmd.Target.Space != "" && settings.Space != cmd.Target.Space {
			return controlInvalid("the target space does not match the thread")
		}
	case "run":
		if !natsx.ValidID(cmd.Target.ID) {
			return controlTargetNotFound()
		}
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		records, err := a.runRecordStore(rctx)
		if err != nil {
			return connect.NewError(connect.CodeUnavailable, errors.New("the run store is unavailable"))
		}
		rec, err := records.Get(rctx, tk, cmd.Target.ID)
		if errors.Is(err, runrecord.ErrNotFound) {
			return runNotFound()
		}
		if err != nil {
			return permissionDenied("the control target was refused")
		}
		if rec.TenantKey != tk || rec.IssuerKey != tenancy.IssuerKeyFor(cmd.Iss) {
			return runNotFound()
		}
		if cmd.Target.Space != "" {
			// The run record proved the tenant; the ThreadIndex owner proves
			// the run's thread, and does not expire with the thread state.
			if err := a.controlThreadOwner(ctx, rec.AT, cmd.Tenant, func(owner agent.ThreadOwner) bool {
				return appauth.ValidThreadID(owner.Thread) && appauth.InternalThreadID(cmd.Iss, owner.Thread) == rec.AT
			}); err != nil {
				return err
			}
			settings, found, err := a.controlThreadSettingsIfPresent(ctx, tk, rec.AT)
			if err != nil {
				return err
			}
			if !found {
				// The thread's state expired: the space cannot be checked
				// (space is not part of thread identity, erratum E-4).
				return nil
			}
			if settings.Iss != cmd.Iss || settings.Tenant != cmd.Tenant {
				return controlTargetNotFound()
			}
			if settings.Space != cmd.Target.Space {
				return controlInvalid("the target space does not match the thread")
			}
		}
	case "space", "skill", "tool", "tenant":
	default:
		return invalidArgument("target")
	}
	return nil
}

// controlThreadOwner checks through ThreadIndex/Owner that the internal thread
// id at belongs to tenant and that matchThread accepts the owner's raw thread
// id. The index key is derived from the issuer, so another app never sees
// this owner. An unknown thread or a different owner answers not found, the
// same as an absent thread.
func (a *api) controlThreadOwner(ctx context.Context, at, tenant string, matchThread func(agent.ThreadOwner) bool) error {
	if !natsx.ValidID(at) {
		return controlTargetNotFound()
	}
	if a.sender == nil {
		return appUnavailable()
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var owner agent.ThreadOwner
	if err := agent.CallOwner(cctx, a.sender, at, &owner); err != nil {
		var httpErr *restatex.HTTPError
		if errors.As(err, &httpErr) {
			switch httpErr.Status {
			case http.StatusNotFound:
				return controlTargetNotFound()
			case http.StatusBadRequest, http.StatusForbidden, http.StatusUnprocessableEntity:
				return permissionDenied("the control target was refused")
			}
		}
		if terminal := restate.AsTerminalError(err); terminal != nil && int(terminal.Code()) == http.StatusNotFound {
			return controlTargetNotFound()
		}
		return connect.NewError(connect.CodeUnavailable, errors.New("read the control target"))
	}
	if owner.Tenant != tenant || !matchThread(owner) {
		return controlTargetNotFound()
	}
	return nil
}

// controlThreadSettingsIfPresent reads a thread's current settings like
// controlThreadSettings but reports a thread whose state is gone (expired or
// never written) as found == false instead of an error.
func (a *api) controlThreadSettingsIfPresent(ctx context.Context, tk tenancy.Key, at string) (appauth.Settings, bool, error) {
	settings, err := a.controlThreadSettings(ctx, tk, at)
	if connect.CodeOf(err) == connect.CodeNotFound {
		return appauth.Settings{}, false, nil
	}
	if err != nil {
		return appauth.Settings{}, false, err
	}
	return settings, true, nil
}

// controlThreadSettings reads a thread's current settings authoritatively
// through the Thread object. A missing thread is not found; a transport failure
// is unavailable; a malformed answer fails closed.
func (a *api) controlThreadSettings(ctx context.Context, tk tenancy.Key, at string) (appauth.Settings, error) {
	if !natsx.ValidID(at) {
		return appauth.Settings{}, controlTargetNotFound()
	}
	if a.sender == nil {
		return appauth.Settings{}, appUnavailable()
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var settings appauth.Settings
	if err := agent.CallSettings(cctx, a.sender, agent.ThreadKey(tk, at), &settings); err != nil {
		var httpErr *restatex.HTTPError
		if errors.As(err, &httpErr) {
			switch httpErr.Status {
			case http.StatusNotFound:
				return appauth.Settings{}, controlTargetNotFound()
			case http.StatusBadRequest, http.StatusForbidden, http.StatusUnprocessableEntity:
				return appauth.Settings{}, permissionDenied("the control target was refused")
			}
		}
		return appauth.Settings{}, connect.NewError(connect.CodeUnavailable, errors.New("read the control target"))
	}
	return settings, nil
}

func controlTargetNotFound() error {
	return connect.NewError(connect.CodeNotFound, errors.New("control target not found"))
}

// List is closed (S-2), exactly like Stop: no run-token role can see the
// operator's switches.
func (a *api) List(
	_ context.Context,
	_ *connect.Request[v1.ListRequest],
) (*connect.Response[v1.ListResponse], error) {
	return nil, opsSwitchMoved()
}

// listSwitches returns the switches visible to the operator c: the global ones
// plus the requested tenant's, sorted by scope, kind and name. A tenant's
// switches report the raw tenant id the caller named, never the opaque key the
// switch is stored under. SwitchService/List is its one caller.
func (a *api) listSwitches(ctx context.Context, c controlCaller, tenant, issuer string) ([]controls.Switch, error) {
	if tenant != "" && !natsx.ValidID(tenant) {
		return nil, invalidArgument("tenant")
	}
	if err := a.authorize(c, issuer, tenant); err != nil {
		return nil, err
	}
	tenantKey, err := a.tenantKeyFor(tenant, issuer)
	if err != nil {
		return nil, err
	}

	kv, err := a.controlKV(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := kv.Keys(ctx)
	if err != nil && !errors.Is(err, jetstream.ErrNoKeysFound) {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("list the switches"))
	}
	now := time.Now().UTC()
	out := make([]controls.Switch, 0, len(keys))
	for _, key := range keys {
		kind, name, switchKey, err := controls.ParseKey(key)
		if err != nil {
			continue
		}
		if !switchKey.IsZero() && switchKey != tenantKey {
			continue
		}
		entry, err := kv.Get(ctx, key)
		if err != nil {
			if errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) {
				continue
			}
			return nil, connect.NewError(connect.CodeUnavailable, errors.New("read a switch"))
		}
		var sw controls.Switch
		if err := json.Unmarshal(entry.Value(), &sw); err != nil {
			continue
		}
		if sw.Until != nil && !now.Before(*sw.Until) {
			continue
		}
		// The switch key is an address, not a label. The caller asked for
		// this tenant by its raw id and is authorised for it, so report
		// that scope back rather than the opaque key; a global switch keeps
		// the empty global scope.
		sw.Kind, sw.Name, sw.Tenant = kind, name, ""
		if !switchKey.IsZero() {
			sw.Tenant = tenant
		}
		out = append(out, sw)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Tenant != out[j].Tenant {
			return out[i].Tenant < out[j].Tenant
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// controlTarget validates a kind, name and tenant and builds the switch key
// through controls.Key. The tenant scope is resolved to a tenant key from the
// issuer the request names, so a raw tenant id never becomes a key. Every value
// here comes from the request.
func (a *api) controlTarget(rawKind, rawName, tenant, issuer string) (controls.Kind, string, tenancy.Key, string, error) {
	kind := controls.Kind(rawKind)
	switch kind {
	case controls.KindTool, controls.KindSkill, controls.KindModel, controls.KindRuns:
	default:
		return "", "", tenancy.Key{}, "", controlInvalid("kind must be tool, skill, model or runs")
	}
	if kind == controls.KindRuns {
		if rawName != "" {
			return "", "", tenancy.Key{}, "", controlInvalid("runs has no name")
		}
	} else if rawName == "" {
		return "", "", tenancy.Key{}, "", controlInvalid("name is required")
	}
	k, err := a.tenantKeyFor(tenant, issuer)
	if err != nil {
		return "", "", tenancy.Key{}, "", err
	}
	key, err := controls.Key(kind, rawName, k)
	if err != nil {
		return "", "", tenancy.Key{}, "", controlInvalid("switch key")
	}
	return kind, rawName, k, key, nil
}

// controlKV opens the control bucket. The key is the only writer of that
// bucket; this is the gateway side of the contract.
func (a *api) controlKV(ctx context.Context) (jetstream.KeyValue, error) {
	kv, err := a.js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("open the control store"))
	}
	return kv, nil
}

// deletedRevision returns the bucket revision of key's newest delete marker.
func deletedRevision(ctx context.Context, kv jetstream.KeyValue, key string) (uint64, error) {
	entries, err := kv.History(ctx, key)
	if err != nil {
		return 0, err
	}
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].Operation() == jetstream.KeyValueDelete {
			return entries[i].Revision(), nil
		}
	}
	return 0, errors.New("no delete marker")
}

// previousReason returns the reason of the switch already stored at key, so the
// audit record can say what it replaced. A missing or malformed value is not an
// error: the new change must still happen.
func previousReason(ctx context.Context, kv jetstream.KeyValue, key string) string {
	entry, err := kv.Get(ctx, key)
	if err != nil {
		return ""
	}
	var sw controls.Switch
	if err := json.Unmarshal(entry.Value(), &sw); err != nil {
		return ""
	}
	return sw.Reason
}

// controlInvalid is an InvalidArgument with a short, content-free reason.
func controlInvalid(reason string) error {
	return connect.NewError(connect.CodeInvalidArgument, errors.New(reason))
}

// permissionDenied refuses a caller whose role or scope does not permit the
// operation. It never echoes the role or the tenant.
func permissionDenied(reason string) error {
	return connect.NewError(connect.CodePermissionDenied, errors.New(reason))
}
