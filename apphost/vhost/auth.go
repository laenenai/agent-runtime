package vhost

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/ratelimit"
	"github.com/laenenai/agent-runtime/sdk/go/callbacks"
	"github.com/laenenai/agent-runtime/sdk/go/core"
)

// errRefused is the one opaque error Authenticate returns, whatever the
// reason. It names no token, claim, key or URL: which check failed is a
// dimension for an attacker to search along, so it is never disclosed
// (CONVENTIONS.md, "Errors from a security path").
var errRefused = errors.New("apphost/vhost: the call token was refused")

// Host is one hosted app's virtual host: its configuration and the verifier
// of every runtime deployment configured for it. Verifiers are per
// (app, deployment) and bind the app's own issuer and audience, so a token
// verified for one app can never be verified for another (contract §2.5,
// §16): the app claim and the audience are both derived from this app's
// configuration alone.
type Host struct {
	App       config.App
	verifiers map[string]*callbacks.Verifier
}

// Authenticate verifies one runtime call token for the skills scope s
// (contract §2.5, §2.6, §2.7): the token's typ, algorithm, signature, iss,
// aud, app, scope, actor and lifetime against the deployment whose JWKS this
// app pinned in its configuration. The unverified iss claim is peeked at for
// one purpose only — selecting that pinned verifier; an iss this app has not
// configured is refused without any key being fetched. Every refusal is the
// same opaque error.
func (h *Host) Authenticate(ctx context.Context, authorization string, s ratelimit.Scope) (callbacks.Claims, error) {
	raw, ok := bearerToken(authorization)
	if !ok || len(raw) > core.MaxTokenBytes {
		return callbacks.Claims{}, errRefused
	}
	iss, ok := peekIssuer(raw)
	if !ok {
		return callbacks.Claims{}, errRefused
	}
	verifier, ok := h.verifiers[iss]
	if !ok {
		return callbacks.Claims{}, errRefused
	}
	claims, err := verifier.VerifyCall(ctx, raw, h.App.SkillsAudience, string(s), "runtime")
	if err != nil {
		return callbacks.Claims{}, errRefused
	}
	return claims, nil
}

// Call is the verified view of one app-listener request: which app it
// belongs to, the verified claims of its call token, and the answer's
// request id. The handlers attach it to the context after Authenticate.
type Call struct {
	Host      *Host
	Claims    callbacks.Claims
	RequestID string
}

type (
	callKey      struct{}
	requestIDKey struct{}
)

// WithCall attaches a verified call to the context, for the implementation
// the delivery handlers serve.
func WithCall(ctx context.Context, call Call) context.Context {
	return context.WithValue(ctx, callKey{}, call)
}

// CallFromContext returns the verified call the handler attached, if any.
func CallFromContext(ctx context.Context) (Call, bool) {
	call, ok := ctx.Value(callKey{}).(Call)
	return call, ok
}

// WithRequestID attaches the answer's request id to the request context.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}

// RequestIDFromContext returns the request id the router generated for the
// answer being written.
func RequestIDFromContext(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(requestIDKey{}).(string)
	return id, ok
}

// bearerToken extracts the bearer credential from an Authorization value.
func bearerToken(value string) (string, bool) {
	scheme, token, found := strings.Cut(value, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}

// peekIssuer reads the unverified iss claim of a compact JWS, only to
// select the verifier pinned for that deployment. It validates nothing and
// discards everything else; the value never reaches a log line.
func peekIssuer(raw string) (string, bool) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	var claims struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Iss == "" {
		return "", false
	}
	return claims.Iss, true
}
