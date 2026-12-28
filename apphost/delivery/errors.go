package delivery

import (
	"errors"
	"strconv"
	"time"

	"connectrpc.com/connect"
	appv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/v1"
)

func unauthenticatedError() error {
	return withDomainDetail(connect.CodeUnauthenticated, "unauthenticated", "the call token was refused")
}

func rateLimitedError(retryAfter time.Duration) error {
	err := withDomainDetail(connect.CodeResourceExhausted, "rate_limited", "the call was rate limited")
	if connectErr := new(connect.Error); errors.As(err, &connectErr) {
		connectErr.Meta().Set("Retry-After", retryAfterSeconds(retryAfter))
	}
	return err
}

func retryAfterSeconds(retryAfter time.Duration) string {
	seconds := int64((retryAfter + time.Second - 1) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	return strconv.FormatInt(seconds, 10)
}

func invalidArgumentError(violations []*appv1.ValidationViolation) error {
	if len(violations) == 0 {
		violations = []*appv1.ValidationViolation{violation("request", "invalid", "is invalid")}
	}
	err := connect.NewError(connect.CodeInvalidArgument, errors.New("the request is invalid"))
	detail, detailErr := connect.NewErrorDetail(&appv1.ValidationError{Violations: violations})
	if detailErr != nil {
		return connect.NewError(connect.CodeInternal, errors.New("the request could not be answered"))
	}
	err.AddDetail(detail)
	return err
}

func internalError() error {
	return connect.NewError(connect.CodeInternal, errors.New("the request could not be answered"))
}

func withDomainDetail(code connect.Code, domainCode, message string) error {
	err := connect.NewError(code, errors.New(message))
	detail, detailErr := connect.NewErrorDetail(&appv1.DomainError{Code: domainCode})
	if detailErr != nil {
		return connect.NewError(connect.CodeInternal, errors.New("the request could not be answered"))
	}
	err.AddDetail(detail)
	return err
}
