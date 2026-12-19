package toolgw

import (
	"context"
	"errors"
	"net/url"
	"testing"
)

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// TestClassifyTimeoutBeforeContext: the HTTP client's timeout can fire just
// before the call's context deadline; the call is still a timeout.
func TestClassifyTimeoutBeforeContext(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		err  error
		want string
	}{
		"client timeout":    {&url.Error{Op: "Post", URL: "http://x", Err: timeoutErr{}}, "timeout"},
		"wrapped deadline":  {errors.Join(errors.New("calling"), context.DeadlineExceeded), "timeout"},
		"refused":           {errors.New("connection refused"), "upstream_error"},
		"nil error, no ctx": {nil, "upstream_error"},
	}
	for name, c := range cases {
		if got := classify(ctx, nil, c.err); got != c.want {
			t.Errorf("%s: classify = %q, want %q", name, got, c.want)
		}
	}
	st := &capState{}
	st.hit.Store(true)
	if got := classify(ctx, st, timeoutErr{}); got != "too_large" {
		t.Errorf("cap hit wins: got %q", got)
	}
}
