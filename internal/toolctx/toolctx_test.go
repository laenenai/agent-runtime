package toolctx_test

import (
	"net/http"
	"testing"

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
