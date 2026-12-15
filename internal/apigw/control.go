package apigw

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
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
)

// The two development roles the control API accepts. They are header values,
// not authenticated identities: OIDC replaces DevAuth in a later stage.
const (
	rolePlatformAdmin = "platform-admin"
	roleTenantAdmin   = "tenant-admin"
)

// Control API limits. A reason is required and is shown to the model and the
// user, so it is bounded; a stop may last at most thirty days.
const (
	maxReasonChars = 200
	maxStopSeconds = 30 * 24 * 60 * 60
)

// controlCaller is the authenticated identity of one control request.
type controlCaller struct {
	role   string
	tenant string
	user   string
}

// controlCallerKey is the request context key holding a controlCaller.
type controlCallerKey struct{}

// controlAuthInterceptor authenticates ControlService calls. It is separate
// from authInterceptor because a control caller carries a role, and a
// platform-admin acts outside any tenant.
type controlAuthInterceptor struct {
	devAuth bool
}

// newControlAuthInterceptor returns the interceptor for one gateway.
func newControlAuthInterceptor(devAuth bool) connect.Interceptor {
	return &controlAuthInterceptor{devAuth: devAuth}
}

func (i *controlAuthInterceptor) authenticate(header http.Header) (controlCaller, error) {
	if !i.devAuth {
		return controlCaller{}, connect.NewError(connect.CodeUnauthenticated, errors.New("development auth is not enabled"))
	}
	role := header.Get("X-Role")
	switch role {
	case rolePlatformAdmin, roleTenantAdmin:
	default:
		return controlCaller{}, permissionDenied("control role")
	}
	user := header.Get("X-User")
	if user == "" {
		return controlCaller{}, connect.NewError(connect.CodeUnauthenticated, errors.New("X-User is required"))
	}
	tenant := header.Get("X-Tenant")
	if role == roleTenantAdmin && tenant == "" {
		return controlCaller{}, permissionDenied("tenant admin without a tenant")
	}
	return controlCaller{role: role, tenant: tenant, user: user}, nil
}

// WrapUnary implements connect.Interceptor.
func (i *controlAuthInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		c, err := i.authenticate(req.Header())
		if err != nil {
			return nil, err
		}
		return next(context.WithValue(ctx, controlCallerKey{}, c), req)
	}
}

// WrapStreamingClient implements connect.Interceptor. ControlService has no
// client streams.
func (i *controlAuthInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

// WrapStreamingHandler implements connect.Interceptor. ControlService has no
// server streams, but the interceptor is complete for a future one.
func (i *controlAuthInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		c, err := i.authenticate(conn.RequestHeader())
		if err != nil {
			return err
		}
		return next(context.WithValue(ctx, controlCallerKey{}, c), conn)
	}
}

// controlCallerFrom returns the caller the interceptor put in ctx.
func controlCallerFrom(ctx context.Context) (controlCaller, error) {
	c, ok := ctx.Value(controlCallerKey{}).(controlCaller)
	if !ok {
		return controlCaller{}, connect.NewError(connect.CodeUnauthenticated, errors.New("no control caller in context"))
	}
	return c, nil
}

// authorize permits a platform-admin any scope, and a tenant-admin only its own
// tenant. A global scope is never a tenant admin's.
func (c controlCaller) authorize(tenant string) error {
	if c.role == rolePlatformAdmin {
		return nil
	}
	if tenant == "" || tenant != c.tenant {
		return permissionDenied("tenant admin may only manage its own tenant's switches")
	}
	return nil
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
	kind, name, tenant, key, err := controlTarget(req.Msg.GetKind(), req.Msg.GetName(), req.Msg.GetTenant())
	if err != nil {
		return nil, err
	}
	if err := c.authorize(tenant); err != nil {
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
		Tenant:         tenant,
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
	kind, name, tenant, key, err := controlTarget(req.Msg.GetKind(), req.Msg.GetName(), req.Msg.GetTenant())
	if err != nil {
		return nil, err
	}
	if err := c.authorize(tenant); err != nil {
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
		Tenant:         tenant,
		By:             c.user,
		At:             now,
		PreviousReason: previous,
	}
	if err := audit.PublishControl(ctx, a.js, rec, revision); err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("publish the control audit record"))
	}
	return connect.NewResponse(&v1.ResumeResponse{}), nil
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
		kind, name, switchTenant, err := controls.ParseKey(key)
		if err != nil {
			continue
		}
		if switchTenant != "" && switchTenant != tenant {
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
		sw.Kind, sw.Name, sw.Tenant = kind, name, switchTenant
		out = append(out, toControlSwitch(sw))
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
// through controls.Key. Every value here comes from the request.
func controlTarget(rawKind, rawName, tenant string) (controls.Kind, string, string, string, error) {
	kind := controls.Kind(rawKind)
	switch kind {
	case controls.KindTool, controls.KindSkill, controls.KindModel, controls.KindRuns:
	default:
		return "", "", "", "", controlInvalid("kind must be tool, skill, model or runs")
	}
	if kind == controls.KindRuns {
		if rawName != "" {
			return "", "", "", "", controlInvalid("runs has no name")
		}
	} else if rawName == "" {
		return "", "", "", "", controlInvalid("name is required")
	}
	if tenant != "" && !natsx.ValidID(tenant) {
		return "", "", "", "", invalidArgument("tenant")
	}
	key, err := controls.Key(kind, rawName, tenant)
	if err != nil {
		return "", "", "", "", controlInvalid("switch key")
	}
	return kind, rawName, tenant, key, nil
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
