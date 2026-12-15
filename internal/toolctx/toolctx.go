// Package toolctx carries the trusted context the runtime attaches to every
// internal tool call: who the call is for, which run it belongs to, the model
// and its window, the data label, and how many tokens the run has used.
//
// The values come from the request and the run's own state, never from a tool
// call's arguments. A tool server reads them from the X-AR-* request headers
// with FromHeader; it must not accept the same names from an MCP argument or
// any other model-controlled channel.
package toolctx

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/laenenai/agent-runtime/internal/natsx"
)

// The header names are a wire contract between the runtime and every tool
// server behind the gateway. They are exported so a server and a test name the
// same string.
const (
	HeaderTenant        = "X-AR-Tenant"
	HeaderUser          = "X-AR-User"
	HeaderThread        = "X-AR-Thread"
	HeaderRun           = "X-AR-Run"
	HeaderModel         = "X-AR-Model"
	HeaderLabel         = "X-AR-Label"
	HeaderContextWindow = "X-AR-Context-Window"
	HeaderTokensUsed    = "X-AR-Tokens-Used" //nolint:gosec // a header name, not a credential
)

// Context is the trusted context of one run, as an internal tool sees it.
// Identifiers are validated before they become headers or state, and the
// numbers are never negative.
type Context struct {
	Tenant        string
	User          string
	Thread        string
	Run           string
	Model         string
	Label         string
	ContextWindow int
	TokensUsed    int
	// Claims is the verified run token's identity: the space the run belongs
	// to, the roles the caller holds and the skill names it may use. It is nil
	// for a run started without one (a test, or the walking skeleton's dev
	// path). It is a pointer so Context stays comparable.
	Claims *TokenClaims
}

// TokenClaims is the part of a run token's identity a run carries internally.
// It deliberately has no skill URL or hash: a skill URL is a bearer credential
// and must not travel where a tool context might be rendered.
type TokenClaims struct {
	Space  string
	Roles  []string
	Skills []string
}

// Header renders the context as the request headers every internal tool call
// carries.
func (c Context) Header() http.Header {
	h := make(http.Header, 8)
	h.Set(HeaderTenant, c.Tenant)
	h.Set(HeaderUser, c.User)
	h.Set(HeaderThread, c.Thread)
	h.Set(HeaderRun, c.Run)
	h.Set(HeaderModel, c.Model)
	h.Set(HeaderLabel, c.Label)
	h.Set(HeaderContextWindow, strconv.Itoa(c.ContextWindow))
	h.Set(HeaderTokensUsed, strconv.Itoa(c.TokensUsed))
	return h
}

// FromHeader parses the trusted context a tool server received. The four
// identifiers and the two numbers are required: a request without a valid
// tenant, user, thread and run has no trusted context, and a server that needs
// one must refuse it rather than guess.
//
// Identifier errors name the field but never echo the value: a header comes
// from outside the process and may carry anything.
func FromHeader(h http.Header) (Context, error) {
	c := Context{
		Tenant: h.Get(HeaderTenant),
		User:   h.Get(HeaderUser),
		Thread: h.Get(HeaderThread),
		Run:    h.Get(HeaderRun),
		Model:  h.Get(HeaderModel),
		Label:  h.Get(HeaderLabel),
	}
	for _, f := range []struct {
		name  string
		value string
	}{
		{HeaderTenant, c.Tenant},
		{HeaderUser, c.User},
		{HeaderThread, c.Thread},
		{HeaderRun, c.Run},
	} {
		if !natsx.ValidID(f.value) {
			return Context{}, fmt.Errorf("toolctx: %s: %w", f.name, natsx.ErrInvalidID)
		}
	}

	window, err := nonNegative(h, HeaderContextWindow)
	if err != nil {
		return Context{}, err
	}
	used, err := nonNegative(h, HeaderTokensUsed)
	if err != nil {
		return Context{}, err
	}
	c.ContextWindow = window
	c.TokensUsed = used
	return c, nil
}

// nonNegative parses one required header as a non-negative integer.
func nonNegative(h http.Header, name string) (int, error) {
	raw := h.Get(name)
	if raw == "" {
		return 0, errors.New("toolctx: " + name + ": missing")
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, errors.New("toolctx: " + name + ": must be a non-negative integer")
	}
	return n, nil
}

// contextKey is the request-context key for a parsed Context. An unexported
// struct type cannot collide with another package's key.
type contextKey struct{}

// WithContext stores c in ctx for a tool handler that wants the trusted values
// beyond the headers.
func WithContext(ctx context.Context, c Context) context.Context {
	return context.WithValue(ctx, contextKey{}, c)
}

// FromContext returns the trusted context a middleware stored in ctx.
func FromContext(ctx context.Context) (Context, bool) {
	c, ok := ctx.Value(contextKey{}).(Context)
	return c, ok
}

// IsContextHeader reports whether name belongs to this package's header set.
// The MCP transport uses it to strip any X-AR-* header a model-controlled
// argument may have smuggled into an outgoing request.
func IsContextHeader(name string) bool {
	return strings.HasPrefix(strings.ToLower(name), "x-ar-")
}
