package callerauth

import (
	"net/http"
	"strings"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// ErrRefused is the one answer every refused caller gets, whatever the reason:
// no id, no reason text. The metric carries the reason.
var ErrRefused = restate.ToTerminalError(errRefused{}, restate.WithErrorCode(http.StatusForbidden))

type errRefused struct{}

func (errRefused) Error() string { return "caller refused" }

// Require verifies the invocation's X-Internal-Caller token for aud
// ("Service/Handler") and key at the top of a handler. key is the Restate key
// the token must name: restate.Key(ctx) in a keyed handler, empty in an
// unkeyed one, or the target object's key in a gate that forwards to it. The check runs once, inside a
// journaled step, so a replay (when the token may have expired) or a Restate
// retry of the same invocation reuses the recorded outcome. The jti is
// claimed under the invocation id: a retry whose first attempt claimed it but
// lost the step's result claims it again. Any refusal returns ErrRefused.
func Require(ctx restate.Context, v *Verifier, aud, key string) error {
	req := ctx.Request()
	token := headerValue(req.Headers)
	body := req.Body
	owner := req.ID
	outcome, err := restate.Run(ctx, func(rc restate.RunContext) (Outcome, error) {
		o, err := v.Verify(rc, token, aud, key, body, owner)
		if err != nil {
			// The replay store is unavailable: retry the step rather than
			// refuse a genuine caller or accept an unchecked jti.
			return "", err
		}
		telemetry.Metrics().CallerAuthVerify.Add(rc, telemetry.CallerAuthOutcome(o))
		return o, nil
	}, restate.WithName("callerauth.verify"))
	if err != nil {
		return err
	}
	if outcome != OutcomeOK {
		return ErrRefused
	}
	return nil
}

// headerValue finds the caller header whatever case the ingress forwarded it
// in.
func headerValue(h restate.StringMap) string {
	if h == nil {
		return ""
	}
	if v := h.Get(Header); v != "" {
		return v
	}
	if v := h.Get(strings.ToLower(Header)); v != "" {
		return v
	}
	for k, v := range h.Iter() {
		if strings.EqualFold(k, Header) {
			return v
		}
	}
	return ""
}
