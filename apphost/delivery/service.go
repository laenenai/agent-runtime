// Package delivery serves SkillDelivery from approved registry records. It
// decides qualified-name visibility before any version lookup, omits invisible
// and unapproved refs uniformly, and binds opaque search continuations to the
// verified app and caller. Queries, page tokens and claim values never enter
// logs, errors or audit payloads.
package delivery

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"time"

	"connectrpc.com/connect"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/ratelimit"
	"github.com/laenenai/agent-runtime/apphost/store"
	"github.com/laenenai/agent-runtime/apphost/vhost"
	skillsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1"
	skillsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1/v1connect"
	threadsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/threads/v1"
	appv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/v1"
)

// Delivery request and continuation bounds from the app-runtime contract.
const (
	MaxSuggestions     = 16
	MaxStatusRefs      = 64
	DefaultPageSize    = 20
	MaxPageSize        = 50
	MaxQueryCodePoints = 200
	MaxPageTokenBytes  = 512
	PageTokenTTL       = 15 * time.Minute
	MaxSearchOffset    = 1000
)

// Deps wires one SkillDelivery service. The Limiter is constructed by the
// server wiring task; delivery only applies it after token verification.
type Deps struct {
	Store   store.Store
	Pages   *PageTokens
	Limiter *ratelimit.Limiter
	Logger  *slog.Logger
	Now     func() time.Time
}

// Service implements skillsconnect.SkillDeliveryHandler.
type Service struct {
	store   store.Store
	pages   *PageTokens
	limiter *ratelimit.Limiter
	logger  *slog.Logger
	now     func() time.Time

	bundleWriteTimeout time.Duration
}

// NewService constructs a SkillDelivery service.
func NewService(deps Deps) *Service {
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	now := deps.Now
	if now == nil {
		now = time.Now
	}
	return &Service{store: deps.Store, pages: deps.Pages, limiter: deps.Limiter, logger: logger, now: now}
}

// RPCHandler authenticates every procedure for its declared scope before it
// builds a limiter key from the verified claims. An unauthenticated or refused
// call therefore creates no limiter key.
func (s *Service) RPCHandler(host *vhost.Host) http.Handler {
	interceptor := connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, request connect.AnyRequest) (connect.AnyResponse, error) {
			scope := scopeForProcedure(request.Spec().Procedure)
			if scope == "" {
				return nil, internalError()
			}
			claims, err := host.Authenticate(ctx, request.Header().Get("Authorization"), scope)
			if err != nil {
				return nil, unauthenticatedError()
			}
			if s.limiter == nil {
				return nil, internalError()
			}
			allowed, retryAfter := s.limiter.Allow(scope, ratelimit.Key{
				App: host.App.Name, Deployment: claims.Issuer, Tenant: claims.Tenant,
				Thread: claims.Thread, MJTI: claims.MJTI,
			})
			if !allowed {
				s.auditRateLimited(ctx, host.App.Issuer, request.Spec().Procedure)
				return nil, rateLimitedError(retryAfter)
			}
			requestID, _ := vhost.RequestIDFromContext(ctx)
			ctx = vhost.WithCall(ctx, vhost.Call{Host: host, Claims: claims, RequestID: requestID})
			return next(ctx, request)
		}
	})
	_, handler := skillsconnect.NewSkillDeliveryHandler(s,
		connect.WithInterceptors(interceptor), connect.WithReadMaxBytes(64<<10))
	return handler
}

func scopeForProcedure(procedure string) ratelimit.Scope {
	switch procedure {
	case skillsconnect.SkillDeliveryGetSuggestedSkillsProcedure, skillsconnect.SkillDeliveryGetStatusProcedure:
		return ratelimit.ScopeStatus
	case skillsconnect.SkillDeliverySearchSkillsProcedure:
		return ratelimit.ScopeSearch
	default:
		return ""
	}
}

// GetSuggestedSkills returns at most 16 usable skills and the total before the
// suggestion limit. Suggestion scores are always zero.
func (s *Service) GetSuggestedSkills(ctx context.Context, request *connect.Request[skillsv1.GetSuggestedSkillsRequest]) (response *connect.Response[skillsv1.GetSuggestedSkillsResponse], err error) {
	_, issuer, caller, err := s.callContext(ctx)
	if err != nil || s.store == nil {
		return nil, internalError()
	}
	audit := s.startAudit(issuer, "GetSuggestedSkills")
	defer func() { s.finishAudit(ctx, audit, &err) }()
	if request == nil || request.Msg == nil {
		return nil, invalidArgumentError(nil)
	}
	runState, violations := ValidateRunState(request.Msg.RunState, "run_state")
	if len(violations) != 0 {
		return nil, invalidArgumentError(violations)
	}
	versions, total, err := s.store.Usable(ctx, store.UsableQuery{
		Issuer: issuer, Caller: caller, RunState: runState, Now: s.now(), Limit: MaxSuggestions,
	})
	if err != nil {
		return nil, internalError()
	}
	hits := make([]*skillsv1.SkillHit, 0, len(versions))
	for _, version := range versions {
		hits = append(hits, skillHit(version, 0))
	}
	if total < 0 || int64(total) > math.MaxUint32 {
		return nil, internalError()
	}
	return connect.NewResponse(&skillsv1.GetSuggestedSkillsResponse{
		Skills: hits, TotalAvailable: uint32(total), //nolint:gosec // The guard above proves total fits uint32.
	}), nil
}

// GetStatus answers each distinct visible approved ref once. Invisible and
// unapproved refs are omitted before any registry lookup that could reveal them.
func (s *Service) GetStatus(ctx context.Context, request *connect.Request[skillsv1.GetStatusRequest]) (response *connect.Response[skillsv1.GetStatusResponse], err error) {
	_, issuer, caller, err := s.callContext(ctx)
	if err != nil || s.store == nil {
		return nil, internalError()
	}
	audit := s.startAudit(issuer, "GetStatus")
	if request != nil && request.Msg != nil {
		audit.Refs = len(request.Msg.Skills)
	}
	defer func() { s.finishAudit(ctx, audit, &err) }()
	if request == nil || request.Msg == nil {
		return nil, invalidArgumentError(nil)
	}
	runState, runStateViolations := ValidateRunState(request.Msg.RunState, "run_state")
	refs, refViolations := validateRefs(request.Msg.Skills)
	violations := runStateViolations
	violations = append(violations, refViolations...)
	if len(violations) != 0 {
		return nil, invalidArgumentError(violations)
	}
	states := make([]*skillsv1.SkillState, 0, len(refs))
	for _, ref := range refs {
		// This check is deliberately before GetVersion and StopsFor: an
		// invisible ref creates no existence-dependent lookup or timing.
		if !domain.Visible(ref.name, caller) {
			continue
		}
		tenant := caller.Tenant
		if level, _ := ref.name.Level(); level == domain.NamePlatform {
			tenant = ""
		}
		version, getErr := s.store.GetVersion(ctx, issuer, tenant, ref.name, ref.hash)
		if errors.Is(getErr, store.ErrNotFound) {
			continue
		}
		if getErr != nil {
			return nil, internalError()
		}
		if version.State != domain.VersionApproved {
			continue
		}
		if version.Policy == nil {
			return nil, internalError()
		}
		stops, stopErr := s.store.StopsFor(ctx, issuer, version.Tenant, version.Name)
		if stopErr != nil {
			return nil, internalError()
		}
		stopped := false
		for _, stop := range stops {
			if stop.InEffect(s.now()) && stop.Covers(version.Name, version.Hash, caller.Space) {
				stopped = true
				break
			}
		}
		state := &skillsv1.SkillState{Skill: skillRef(version)}
		switch {
		case stopped:
			state.State = skillsv1.SkillState_STATE_STOPPED
		case !version.Policy.Admits(runState):
			state.State = skillsv1.SkillState_STATE_EXCLUDED_BY_RUN_STATE
			state.Policy = protoPolicy(version.Policy)
		default:
			state.State = skillsv1.SkillState_STATE_ACTIVE
			state.Policy = protoPolicy(version.Policy)
		}
		states = append(states, state)
	}
	return connect.NewResponse(&skillsv1.GetStatusResponse{Skills: states}), nil
}

// SearchSkills returns one page of usable matches. The continuation carries no
// query and is valid only for this app, verified call identity, query digest and
// run state, within PageTokenTTL and MaxSearchOffset.
func (s *Service) SearchSkills(ctx context.Context, request *connect.Request[skillsv1.SearchSkillsRequest]) (response *connect.Response[skillsv1.SearchSkillsResponse], err error) {
	call, issuer, caller, err := s.callContext(ctx)
	if err != nil || s.store == nil || s.pages == nil {
		return nil, internalError()
	}
	audit := s.startAudit(issuer, "SearchSkills")
	defer func() { s.finishAudit(ctx, audit, &err) }()
	if request == nil || request.Msg == nil {
		return nil, invalidArgumentError(nil)
	}
	runState, violations := ValidateRunState(request.Msg.RunState, "run_state")
	violations = append(violations, validateSearch(request.Msg.Query, request.Msg.PageSize, request.Msg.PageToken)...)
	if len(violations) != 0 {
		return nil, invalidArgumentError(violations)
	}
	pageSize := int(request.Msg.PageSize)
	if pageSize == 0 {
		pageSize = DefaultPageSize
	}
	binding := PageBinding{
		Issuer: issuer, Deployment: call.Claims.Issuer, Sub: call.Claims.Sub,
		Thread: call.Claims.Thread, MJTI: call.Claims.MJTI,
		QueryDigest: sha256.Sum256([]byte(request.Msg.Query)), RunState: runState,
	}
	offset := 0
	if request.Msg.PageToken != "" {
		decoded, decodeErr := s.pages.Decode(request.Msg.PageToken, binding)
		if decodeErr != nil {
			return nil, invalidArgumentError([]*appv1.ValidationViolation{violation("page_token", "invalid", "is invalid or expired")})
		}
		offset = decoded
	}
	if offset < 0 || offset > MaxSearchOffset {
		return nil, invalidArgumentError([]*appv1.ValidationViolation{violation("page_token", "invalid", "exceeds the maximum search offset")})
	}
	matches, searchErr := s.store.Search(ctx, store.SearchQuery{
		Issuer: issuer, Caller: caller, RunState: runState, Now: s.now(),
		Query: request.Msg.Query, Limit: pageSize + 1, Offset: offset,
	})
	if searchErr != nil {
		return nil, internalError()
	}
	nextPageToken := ""
	next := offset + pageSize
	if len(matches) > pageSize {
		matches = matches[:pageSize]
		if next <= MaxSearchOffset {
			nextPageToken = s.pages.Encode(binding, next)
			if nextPageToken == "" {
				return nil, internalError()
			}
		}
	}
	hits := make([]*skillsv1.SkillHit, 0, len(matches))
	for _, match := range matches {
		hits = append(hits, skillHit(match.Version, match.Score))
	}
	audit.Hits = len(hits)
	return connect.NewResponse(&skillsv1.SearchSkillsResponse{Hits: hits, NextPageToken: nextPageToken}), nil
}

func (s *Service) callContext(ctx context.Context) (vhost.Call, domain.Issuer, domain.Caller, error) {
	call, ok := vhost.CallFromContext(ctx)
	if !ok || call.Host == nil {
		return vhost.Call{}, "", domain.Caller{}, internalError()
	}
	issuer, err := domain.ParseIssuer(call.Host.App.Issuer)
	if err != nil {
		return vhost.Call{}, "", domain.Caller{}, internalError()
	}
	caller, err := verifiedCaller(call.Claims)
	if err != nil {
		return vhost.Call{}, "", domain.Caller{}, err
	}
	return call, issuer, caller, nil
}

func skillRef(version domain.Version) *skillsv1.SkillRef {
	return &skillsv1.SkillRef{Name: string(version.Name), Hash: string(version.Hash)}
}

func skillHit(version domain.Version, score float32) *skillsv1.SkillHit {
	return &skillsv1.SkillHit{
		Skill: skillRef(version), Description: version.Description,
		Tags: append([]string(nil), version.Tags...), Score: score, Policy: protoPolicy(version.Policy),
	}
}

func protoPolicy(policy *domain.Policy) *skillsv1.SkillPolicy {
	if policy == nil {
		return nil
	}
	return &skillsv1.SkillPolicy{
		MaxClassification: &threadsv1.SensitivityLabel{
			Level: policy.MaxClassification.Level.String(), Compartments: append([]string(nil), policy.MaxClassification.Compartments...),
		},
		Tools: append([]string(nil), policy.Tools...), RequiresLocalModel: policy.RequiresLocalModel,
	}
}

var _ skillsconnect.SkillDeliveryHandler = (*Service)(nil)
