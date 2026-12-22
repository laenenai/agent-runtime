package apigw

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"
	"google.golang.org/protobuf/types/known/timestamppb"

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

// The control roles a verified run token may carry. platform_admin acts
// globally; admin only within its own tenant. They are claims, not headers.
const (
	rolePlatformAdmin = "platform_admin"
	roleAdmin         = "admin"
)

// Control API limits. A reason is required and is shown to the model and the
// user, so it is bounded; a stop may last at most thirty days.
const (
	maxReasonChars = 200
	maxStopSeconds = 30 * 24 * 60 * 60
)

// controlRole is the scope a caller's token grants.
type controlRole int

const (
	controlRoleNone controlRole = iota
	controlRolePlatform
	controlRoleTenant
)

// controlCaller is the authenticated identity of one control request. The
// run-token path derives it from the token's roles (one home tenant, one home
// issuer); the operator path derives it from the pinned operator certificate
// (a set of tenants, no home issuer: an operator is a runtime-side identity,
// never an app's). The switch bodies take this one type, so the scope rules
// have a single implementation.
type controlCaller struct {
	role    controlRole
	tenants []string
	issuer  string
	user    string
}

// controlCallerFrom builds the control caller from the run token the shared
// interceptor verified. A token with neither control role is refused: the
// runtime's public services share one authentication rule.
func controlCallerFrom(ctx context.Context) (controlCaller, error) {
	c, err := callerFrom(ctx)
	if err != nil {
		return controlCaller{}, err
	}
	switch {
	case hasRole(c.claims.Roles, rolePlatformAdmin):
		return controlCaller{role: controlRolePlatform, issuer: c.claims.Issuer, user: c.user}, nil
	case hasRole(c.claims.Roles, roleAdmin):
		return controlCaller{role: controlRoleTenant, tenants: []string{c.tenant}, issuer: c.claims.Issuer, user: c.user}, nil
	default:
		return controlCaller{}, permissionDenied("a control role is required")
	}
}

// authorize permits a platform_admin any scope, and an admin only its own
// tenants. A global scope is never a tenant admin's.
func (c controlCaller) authorize(tenant string) error {
	switch c.role {
	case controlRolePlatform:
		return nil
	case controlRoleTenant:
		if tenant == "" || !slices.Contains(c.tenants, tenant) {
			return permissionDenied("admin may only manage its own tenant's switches")
		}
		return nil
	default:
		return permissionDenied("a control role is required")
	}
}

// authorizeIssuer keeps a tenant admin inside its own app: the same tenant id
// under another issuer is another tenant, so naming that issuer must not widen
// the admin's scope. An operator (no home issuer) is confined by its registry
// entry's tenant ids alone.
func (c controlCaller) authorizeIssuer(issuer string) error {
	if c.role == controlRoleTenant && c.issuer != "" && issuer != c.issuer {
		return permissionDenied("admin may only manage its own issuer's switches")
	}
	return nil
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

// Stop sets a switch on behalf of the run token's roles, then publishes its
// audit record.
func (a *api) Stop(
	ctx context.Context,
	req *connect.Request[v1.StopRequest],
) (*connect.Response[v1.StopResponse], error) {
	c, err := controlCallerFrom(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.stopSwitch(ctx, c,
		req.Msg.GetKind(), req.Msg.GetName(), req.Msg.GetTenant(), req.Msg.GetIssuer(),
		req.Msg.GetReason(), req.Msg.GetDurationSec()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.StopResponse{}), nil
}

// stopSwitch validates one stop for the authenticated caller c, writes it to
// the control store and publishes its audit record. ControlService/Stop (the
// run token's roles) and SwitchService/Stop (a pinned operator) share this
// body; only the caller differs.
func (a *api) stopSwitch(ctx context.Context, c controlCaller, rawKind, rawName, tenant, issuer, reason string, seconds int64) error {
	if err := c.authorize(tenant); err != nil {
		return err
	}
	if err := c.authorizeIssuer(issuer); err != nil {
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

// Resume removes a switch on behalf of the run token's roles, then publishes
// its audit record.
func (a *api) Resume(
	ctx context.Context,
	req *connect.Request[v1.ResumeRequest],
) (*connect.Response[v1.ResumeResponse], error) {
	c, err := controlCallerFrom(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.resumeSwitch(ctx, c,
		req.Msg.GetKind(), req.Msg.GetName(), req.Msg.GetTenant(), req.Msg.GetIssuer()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.ResumeResponse{}), nil
}

// resumeSwitch removes one switch for the authenticated caller c, then
// publishes its audit record. ControlService/Resume and SwitchService/Resume
// share this body; only the caller differs.
func (a *api) resumeSwitch(ctx context.Context, c controlCaller, rawKind, rawName, tenant, issuer string) error {
	if err := c.authorize(tenant); err != nil {
		return err
	}
	if err := c.authorizeIssuer(issuer); err != nil {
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
	result, err := store.ApplyStop(applyCtx, tenantKey, cmd, time.Now().UTC())
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("apply the control command"))
	}
	out := v1.ApplyAppControlResponse_RESULT_STALE
	if result == appcontrols.Applied {
		out = v1.ApplyAppControlResponse_RESULT_APPLIED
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
	if err := a.sender.Call(cctx, threadIndexService, at, threadIndexOwner, nil, &owner); err != nil {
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
	if err := a.sender.Call(cctx, threadService, agent.ThreadKey(tk, at), settingsHandler, nil, &settings); err != nil {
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

// List returns the active switches for the caller's scope: the global ones plus
// the requested tenant's, when the caller may see that tenant.
func (a *api) List(
	ctx context.Context,
	req *connect.Request[v1.ListRequest],
) (*connect.Response[v1.ListResponse], error) {
	c, err := controlCallerFrom(ctx)
	if err != nil {
		return nil, err
	}
	switches, err := a.listSwitches(ctx, c, req.Msg.GetTenant(), req.Msg.GetIssuer())
	if err != nil {
		return nil, err
	}
	out := make([]*v1.Switch, 0, len(switches))
	for _, sw := range switches {
		out = append(out, toControlSwitch(sw))
	}
	return connect.NewResponse(&v1.ListResponse{Switches: out}), nil
}

// listSwitches returns the switches visible to the caller: the global ones
// plus the requested tenant's, sorted by scope, kind and name. A tenant's
// switches report the raw tenant id the caller named, never the opaque key the
// switch is stored under. ControlService/List and SwitchService/List share this
// body; only the caller differs.
func (a *api) listSwitches(ctx context.Context, c controlCaller, tenant, issuer string) ([]controls.Switch, error) {
	if tenant != "" && !natsx.ValidID(tenant) {
		return nil, invalidArgument("tenant")
	}
	if err := c.authorize(tenant); err != nil {
		return nil, err
	}
	if err := c.authorizeIssuer(issuer); err != nil {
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

// toControlSwitch maps a stored switch onto its wire type.
func toControlSwitch(sw controls.Switch) *v1.Switch {
	out := &v1.Switch{
		Kind:   string(sw.Kind),
		Name:   sw.Name,
		Tenant: sw.Tenant,
		State:  sw.State,
		Reason: sw.Reason,
		By:     sw.By,
		At:     timestamppb.New(sw.At),
	}
	if sw.Until != nil {
		out.Until = timestamppb.New(*sw.Until)
	}
	return out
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
