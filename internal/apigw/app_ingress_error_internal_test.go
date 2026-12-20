package apigw

import (
	"errors"
	"net/http"
	"testing"

	"connectrpc.com/connect"

	"github.com/laenenai/agent-runtime/internal/restatex"
)

// TestAppGateErrorMapping (R3 Task 16d, Kin M6): a 404 from a ThreadGate call
// means the gate is not registered (a gateway newer than the runtime, as in a
// rollback done in the wrong order), so the caller sees Unavailable and
// retries, never InvalidArgument as if its settings were wrong. A refusal of
// the settings (400, 422) stays InvalidArgument and a conflict keeps the
// caller's code. A direct read's 404 (ThreadIndex/Owner: unknown thread id)
// stays InvalidArgument through appIngressError.
func TestAppGateErrorMapping(t *testing.T) {
	t.Parallel()
	cases := []struct {
		status int
		want   connect.Code
	}{
		{http.StatusNotFound, connect.CodeUnavailable},
		{http.StatusForbidden, connect.CodeUnavailable},
		{http.StatusServiceUnavailable, connect.CodeUnavailable},
		{http.StatusBadRequest, connect.CodeInvalidArgument},
		{http.StatusUnprocessableEntity, connect.CodeInvalidArgument},
		{http.StatusConflict, connect.CodeAlreadyExists},
	}
	for _, tc := range cases {
		err := appGateError(&restatex.HTTPError{Status: tc.status}, connect.CodeAlreadyExists, "conflict")
		if got := connect.CodeOf(err); got != tc.want {
			t.Errorf("status %d: code %v, want %v", tc.status, got, tc.want)
		}
	}
	if got := connect.CodeOf(appGateError(errors.New("dial"), connect.CodeAlreadyExists, "conflict")); got != connect.CodeUnavailable {
		t.Errorf("transport error: code %v, want Unavailable", got)
	}
	if got := connect.CodeOf(appIngressError(&restatex.HTTPError{Status: http.StatusNotFound}, connect.CodeInvalidArgument, "unknown")); got != connect.CodeInvalidArgument {
		t.Errorf("Owner's 404 through appIngressError: code %v, want InvalidArgument", got)
	}
}
