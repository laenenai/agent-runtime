package delivery

import (
	"context"
	"errors"

	"connectrpc.com/connect"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/store"
	"github.com/laenenai/agent-runtime/sdk/go/callbacks"
	skillsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1/v1connect"
)

func (s *Service) startAudit(issuer domain.Issuer, method string) store.DeliveryAudit {
	// Review rule C is deliberately stricter than the general contract audit
	// example: no verified claim value is copied into this row either.
	return store.DeliveryAudit{Issuer: issuer, At: s.now(), Method: method}
}

func (s *Service) finishAudit(ctx context.Context, entry store.DeliveryAudit, responseErr *error) {
	if *responseErr != nil {
		var connectErr *connect.Error
		switch {
		case errors.As(*responseErr, &connectErr) && connectErr.Code() == connect.CodeResourceExhausted:
			entry.Outcome = "rate_limited"
		case errors.As(*responseErr, &connectErr) && connectErr.Code() == connect.CodeInvalidArgument:
			entry.Outcome = "invalid_argument"
		case errors.As(*responseErr, &connectErr) && connectErr.Code() == connect.CodeNotFound:
			entry.Outcome = "not_found"
		case errors.As(*responseErr, &connectErr) && connectErr.Code() == connect.CodePermissionDenied:
			entry.Outcome = "skill_stopped"
		default:
			entry.Outcome = "internal"
		}
	} else {
		entry.Outcome = "ok"
	}
	if err := s.store.AppendDeliveryAudit(ctx, entry); err != nil && *responseErr == nil {
		*responseErr = internalError()
	}
}

func (s *Service) auditRateLimited(ctx context.Context, issuer, procedure string) {
	if s.store == nil {
		return
	}
	entry := s.startAudit(domain.Issuer(issuer), auditMethod(procedure))
	entry.Outcome = "rate_limited"
	// Preserve the rate-limit response when best-effort audit persistence fails;
	// importantly, this path still attempts exactly one row synchronously.
	_ = s.store.AppendDeliveryAudit(ctx, entry)
}

func auditMethod(procedure string) string {
	switch procedure {
	case skillsconnect.SkillDeliveryGetSuggestedSkillsProcedure:
		return "GetSuggestedSkills"
	case skillsconnect.SkillDeliveryGetStatusProcedure:
		return "GetStatus"
	case skillsconnect.SkillDeliverySearchSkillsProcedure:
		return "SearchSkills"
	default:
		return ""
	}
}

func verifiedCaller(claims callbacks.Claims) (domain.Caller, error) {
	tenant, err := domain.ParseTenant(claims.Tenant)
	if err != nil {
		return domain.Caller{}, internalError()
	}
	return domain.Caller{Tenant: tenant, Space: claims.Space, Sub: claims.Sub}, nil
}
