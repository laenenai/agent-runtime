package apigw

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/types/known/timestamppb"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/natsx"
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

// controlCaller is the authenticated identity of one control request, derived
// entirely from the verified run token.
type controlCaller struct {
	role   controlRole
	tenant string
	issuer string
	user   string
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
		return controlCaller{role: controlRoleTenant, tenant: c.tenant, issuer: c.claims.Issuer, user: c.user}, nil
	default:
		return controlCaller{}, permissionDenied("a control role is required")
	}
}

// authorize permits a platform_admin any scope, and an admin only its own
// tenant. A global scope is never a tenant admin's.
func (c controlCaller) authorize(tenant string) error {
	switch c.role {
	case controlRolePlatform:
		return nil
	case controlRoleTenant:
		if tenant == "" || tenant != c.tenant {
			return permissionDenied("admin may only manage its own tenant's switches")
		}
		return nil
	default:
		return permissionDenied("a control role is required")
	}
}

// authorizeIssuer keeps a tenant admin inside its own app: the same tenant id
// under another issuer is another tenant, so naming that issuer must not widen
// the admin's scope.
func (c controlCaller) authorizeIssuer(issuer string) error {
	if c.role == controlRoleTenant && issuer != c.issuer {
		return permissionDenied("admin may only manage its own issuer's switches")
	}
	return nil
}

// issuerKnown reports whether iss names an app this gateway trusts: the
// run-token verifier's issuer (the dev/lite app) or one in the Kin registry.
func (a *api) issuerKnown(iss string) bool {
	if iss == "" {
		return false
	}
	if a.liteIssuer != "" && iss == a.liteIssuer {
		return true
	}
	if a.kin == nil {
		return false
	}
	_, ok := a.kin.Lookup(iss)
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

// Stop sets a switch, then publishes its audit record.
func (a *api) Stop(
	ctx context.Context,
	req *connect.Request[v1.StopRequest],
) (*connect.Response[v1.StopResponse], error) {
	c, err := controlCallerFrom(ctx)
	if err != nil {
		return nil, err
	}
	tenant := req.Msg.GetTenant()
	if err := c.authorize(tenant); err != nil {
		return nil, err
	}
	if err := c.authorizeIssuer(req.Msg.GetIssuer()); err != nil {
		return nil, err
	}
	kind, name, tenantKey, key, err := a.controlTarget(req.Msg.GetKind(), req.Msg.GetName(), tenant, req.Msg.GetIssuer())
	if err != nil {
		return nil, err
	}
	reason := req.Msg.GetReason()
	if strings.TrimSpace(reason) == "" {
		return nil, controlInvalid("reason is required")
	}
	if utf8.RuneCountInString(reason) > maxReasonChars {
		return nil, controlInvalid("reason must be at most 200 characters")
	}
	seconds := req.Msg.GetDurationSec()
	if seconds < 0 || seconds > maxStopSeconds {
		return nil, controlInvalid("duration must be between 0 and 30 days")
	}

	kv, err := a.controlKV(ctx)
	if err != nil {
		return nil, err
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
		return nil, connect.NewError(connect.CodeInternal, errors.New("encode the switch"))
	}
	revision, err := kv.Put(ctx, key, data)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("write the switch"))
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
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("publish the control audit record"))
	}
	return connect.NewResponse(&v1.StopResponse{}), nil
}

// Resume deletes a switch, then publishes its audit record.
func (a *api) Resume(
	ctx context.Context,
	req *connect.Request[v1.ResumeRequest],
) (*connect.Response[v1.ResumeResponse], error) {
	c, err := controlCallerFrom(ctx)
	if err != nil {
		return nil, err
	}
	tenant := req.Msg.GetTenant()
	if err := c.authorize(tenant); err != nil {
		return nil, err
	}
	if err := c.authorizeIssuer(req.Msg.GetIssuer()); err != nil {
		return nil, err
	}
	kind, name, tenantKey, key, err := a.controlTarget(req.Msg.GetKind(), req.Msg.GetName(), tenant, req.Msg.GetIssuer())
	if err != nil {
		return nil, err
	}

	kv, err := a.controlKV(ctx)
	if err != nil {
		return nil, err
	}
	previous := previousReason(ctx, kv, key)
	if err := kv.Delete(ctx, key); err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("delete the switch"))
	}
	// The delete marker carries the revision the audit record is keyed by.
	revision, err := deletedRevision(ctx, kv, key)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, errors.New("read the deleted switch's revision"))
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
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("publish the control audit record"))
	}
	return connect.NewResponse(&v1.ResumeResponse{}), nil
}

// ApplyKinControl refuses a Kin-signed control command until the Kin control
// path lands. It fails closed rather than applying a command it cannot verify.
func (a *api) ApplyKinControl(
	_ context.Context,
	_ *connect.Request[v1.ApplyKinControlRequest],
) (*connect.Response[v1.ApplyKinControlResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("kin control is not implemented"))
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
	tenant := req.Msg.GetTenant()
	if tenant != "" && !natsx.ValidID(tenant) {
		return nil, invalidArgument("tenant")
	}
	if err := c.authorize(tenant); err != nil {
		return nil, err
	}
	if err := c.authorizeIssuer(req.Msg.GetIssuer()); err != nil {
		return nil, err
	}
	tenantKey, err := a.tenantKeyFor(tenant, req.Msg.GetIssuer())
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
	out := make([]*v1.Switch, 0, len(keys))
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
		sw.Kind, sw.Name, sw.Tenant = kind, name, switchKey.String()
		outSwitch := toControlSwitch(sw)
		if !switchKey.IsZero() {
			// The switch key is an address, not a label. The caller asked for
			// this tenant by its raw id and is authorised for it, so report
			// that scope back rather than the opaque key.
			outSwitch.Tenant = tenant
		}
		out = append(out, outSwitch)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].GetTenant() != out[j].GetTenant() {
			return out[i].GetTenant() < out[j].GetTenant()
		}
		if out[i].GetKind() != out[j].GetKind() {
			return out[i].GetKind() < out[j].GetKind()
		}
		return out[i].GetName() < out[j].GetName()
	})
	return connect.NewResponse(&v1.ListResponse{Switches: out}), nil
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
