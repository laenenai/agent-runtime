package toolctx_test

import (
	"net/http"
	"testing"

	"github.com/laenenai/agent-runtime/internal/toolauth"
	"github.com/laenenai/agent-runtime/internal/toolctx"
)

func TestHeaderRoundTrip(t *testing.T) {
	t.Parallel()

	want := toolctx.Context{
		Tenant:        "t1",
		User:          "u1",
		Thread:        "th1",
		Run:           "r1",
		Model:         "glm-4.6",
		Label:         "internal",
		ContextWindow: 131072,
		TokensUsed:    42,
	}

	header := want.Header()
	for _, name := range []string{
		"X-AR-Tenant",
		"X-AR-User",
		"X-AR-Thread",
		"X-AR-Run",
		"X-AR-Model",
		"X-AR-Label",
		"X-AR-Context-Window",
		"X-AR-Tokens-Used",
	} {
		if got := header.Get(name); got == "" {
			t.Errorf("Header() did not set %s", name)
		}
	}

	got, err := toolctx.FromHeader(header)
	if err != nil {
		t.Fatalf("FromHeader: %v", err)
	}
	if got != want {
		t.Errorf("round trip = %+v, want %+v", got, want)
	}
}

func TestFromHeaderRejectsInvalidIDs(t *testing.T) {
	t.Parallel()

	valid := toolctx.Context{
		Tenant:        "t1",
		User:          "u1",
		Thread:        "th1",
		Run:           "r1",
		Model:         "glm-4.6",
		Label:         "internal",
		ContextWindow: 131072,
		TokensUsed:    42,
	}

	tests := map[string]struct {
		name  string
		value string
	}{
		"tenant subject wildcard": {name: "X-AR-Tenant", value: "evil.*"},
		"tenant empty":            {name: "X-AR-Tenant", value: ""},
		"user path separator":     {name: "X-AR-User", value: "a/b"},
		"thread too long":         {name: "X-AR-Thread", value: string(make([]byte, 65))},
		"run subject token":       {name: "X-AR-Run", value: "a>b"},
		"context window negative": {name: "X-AR-Context-Window", value: "-1"},
		"context window not int":  {name: "X-AR-Context-Window", value: "lots"},
		"tokens used negative":    {name: "X-AR-Tokens-Used", value: "-5"},
		"tokens used not int":     {name: "X-AR-Tokens-Used", value: "many"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := valid.Header()
			if tc.value == "" {
				h.Del(tc.name)
			} else {
				h.Set(tc.name, tc.value)
			}
			if _, err := toolctx.FromHeader(h); err == nil {
				t.Fatalf("FromHeader accepted %s=%q", tc.name, tc.value)
			}
		})
	}
}

// TestFromHeaderRejectsMissing keeps the dev-mode middleware simple: absent
// headers are an error, so require=false can tell "no trusted context" from a
// complete one without a second check.
func TestFromHeaderRejectsMissing(t *testing.T) {
	t.Parallel()

	if _, err := toolctx.FromHeader(http.Header{}); err == nil {
		t.Fatal("FromHeader accepted an empty header")
	}
}

func TestFromToken(t *testing.T) {
	t.Parallel()

	claims := toolauth.ToolClaims{
		Subject: "u1",
		Tenant:  "t1",
		Space:   "s1",
		Thread:  "th1",
		Label:   "internal",
		Roles:   []string{"member", "approver"},
		Run:     "r1",
		Scope:   "fx_convert",
	}
	got, err := toolctx.FromToken(claims)
	if err != nil {
		t.Fatalf("FromToken: %v", err)
	}
	want := toolctx.Context{
		Tenant: "t1",
		User:   "u1",
		Thread: "th1",
		Run:    "r1",
		Label:  "internal",
		Claims: &toolctx.TokenClaims{Space: "s1", Roles: []string{"member", "approver"}},
	}
	if got.Tenant != want.Tenant || got.User != want.User || got.Thread != want.Thread ||
		got.Run != want.Run || got.Label != want.Label {
		t.Errorf("identity = %+v, want %+v", got, want)
	}
	if got.Claims == nil || got.Claims.Space != "s1" || len(got.Claims.Roles) != 2 {
		t.Errorf("claims = %+v, want space s1 and two roles", got.Claims)
	}
	if got.ContextWindow != 0 || got.TokensUsed != 0 || got.Model != "" {
		t.Errorf("token context leaked runtime state: %+v", got)
	}
}

// TestFromTokenSpaceOptional proves FromToken accepts an empty space (erratum
// E-4) and still refuses a malformed non-empty one.
func TestFromTokenSpaceOptional(t *testing.T) {
	t.Parallel()

	claims := toolauth.ToolClaims{
		Subject: "u1", Tenant: "t1", Space: "", Thread: "th1", Run: "r1",
	}
	got, err := toolctx.FromToken(claims)
	if err != nil {
		t.Fatalf("FromToken with an empty space: %v", err)
	}
	if got.Claims == nil || got.Claims.Space != "" {
		t.Fatalf("claims = %+v, want empty space", got.Claims)
	}

	claims.Space = "bad space"
	if _, err := toolctx.FromToken(claims); err == nil {
		t.Fatal("FromToken accepted a malformed space")
	}
}

func TestFromTokenRejectsIncompleteIdentity(t *testing.T) {
	t.Parallel()

	valid := toolauth.ToolClaims{
		Subject: "u1", Tenant: "t1", Space: "s1", Thread: "th1", Run: "r1",
	}
	tests := map[string]func(*toolauth.ToolClaims){
		"tenant wildcard": func(c *toolauth.ToolClaims) { c.Tenant = "t.*" },
		"empty subject":   func(c *toolauth.ToolClaims) { c.Subject = "" },
		"malformed space": func(c *toolauth.ToolClaims) { c.Space = "bad space" },
		"path in run":     func(c *toolauth.ToolClaims) { c.Run = "a/b" },
		"empty thread":    func(c *toolauth.ToolClaims) { c.Thread = "" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := valid
			mutate(&c)
			if _, err := toolctx.FromToken(c); err == nil {
				t.Fatal("FromToken accepted an incomplete identity")
			}
		})
	}
}
