package agent_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/restatex"
)

// TestAppControlRequiresSignedCaller (R3 Task 16b, I4 and I2): AppControl's
// public handlers require a signed apigw caller. An unsigned Cancel or
// EndThread, a token naming a key (AppControl is unkeyed), and a token from a
// caller not listed for it are refused with the opaque 403 and change
// nothing: the genuine signed cancel afterwards still applies.
func TestAppControlRequiresSignedCaller(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	mjti := w.newMJTI()
	in := w.cancelInput(mjti, 1)

	unsigned := *w.ing
	unsigned.Caller = nil
	var result appcontrols.Result
	err := unsigned.Call(w.ctx, "AppControl", "", "Cancel", in, &result)
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status != http.StatusForbidden {
		t.Fatalf("unsigned AppControl/Cancel = %v, want 403", err)
	}
	err = unsigned.Call(w.ctx, "AppControl", "", "EndThread", agent.EndThreadInput{TK: w.tk, AT: w.at, Command: in.Command}, &result)
	if !errors.As(err, &httpErr) || httpErr.Status != http.StatusForbidden {
		t.Fatalf("unsigned AppControl/EndThread = %v, want 403", err)
	}

	body, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	post := func(token string) int {
		req, err := http.NewRequestWithContext(w.ctx, http.MethodPost,
			strings.TrimSuffix(w.ing.BaseURL, "/")+"/AppControl/Cancel", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(callerauth.Header, token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	now := time.Now()
	withKey, err := callerauthtest.Signer(callerauth.RoleAPIGW).SignAt(now, callerauthtest.CancelAudience, "some/object", body)
	if err != nil {
		t.Fatal(err)
	}
	if got := post(withKey); got != http.StatusForbidden {
		t.Errorf("a token naming a key for unkeyed AppControl/Cancel: status %d, want 403", got)
	}
	fromRuntime, err := callerauthtest.Signer(callerauth.RoleRuntimeInternal).SignAt(now, callerauthtest.CancelAudience, "", body)
	if err != nil {
		t.Fatal(err)
	}
	if got := post(fromRuntime); got != http.StatusForbidden {
		t.Errorf("runtime-internal (not listed for AppControl/Cancel): status %d, want 403", got)
	}
	if cancelled, err := w.store.Cancelled(w.ctx, w.tk, w.at, mjti, time.Now()); err != nil || cancelled {
		t.Fatalf("Cancelled after refused calls = %v, %v; want false", cancelled, err)
	}

	if err := w.ing.Call(w.ctx, "AppControl", "", "Cancel", in, &result); err != nil {
		t.Fatalf("signed AppControl/Cancel: %v", err)
	}
	if result != appcontrols.Applied {
		t.Fatalf("signed Cancel result = %q, want applied", result)
	}
}
