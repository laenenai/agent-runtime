package session_test

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/testenv"
)

// signalProbe is a test-only object that waits on a named signal, so the
// probe below can try to resolve it from the ingress.
type signalProbe struct{}

func (signalProbe) ServiceName() string { return "SignalProbe" }

type probeIDs struct {
	Invocation string `json:"invocation"`
	Awakeable  string `json:"awakeable"`
	Outcome    string `json:"outcome,omitempty"`
}

// Wait registers an awakeable (only to learn how this invocation's ids are
// shaped) and then waits on the named signal or a minute.
func (signalProbe) Wait(ctx restate.ObjectContext, name string) error {
	aw := restate.Awakeable[[]byte](ctx, restate.WithBinary)
	ids := probeIDs{Invocation: ctx.Request().ID, Awakeable: aw.Id()}
	restate.Set(ctx, "ids", ids)
	sig := restate.Signal[[]byte](ctx, name, restate.WithBinary)
	timer := restate.After(ctx, time.Minute)
	first, terr := restate.WaitFirst(ctx, sig, timer)
	if terr != nil {
		return terr
	}
	if first == timer {
		ids.Outcome = "timeout"
	} else if v, terr := sig.Result(); terr != nil {
		ids.Outcome = "rejected"
	} else {
		ids.Outcome = "signal:" + string(v)
	}
	restate.Set(ctx, "ids", ids)
	return nil
}

// IDs returns the waiting invocation's ids.
func (signalProbe) IDs(ctx restate.ObjectSharedContext) (probeIDs, error) {
	return restate.Get[probeIDs](ctx, "ids")
}

type ringInput struct {
	Invocation string `json:"invocation"`
	Name       string `json:"name"`
}

// Ring resolves the named signal from inside Restate: the positive control.
func (signalProbe) Ring(ctx restate.ObjectSharedContext, in ringInput) error {
	restate.ResolveSignal(ctx, in.Invocation, in.Name, []byte("genuine"), restate.WithBinary)
	return nil
}

// TestNamedSignalNotResolvableFromIngress (R3 Task 16c probe): sdk-go 1.2.1
// has named signals (restate.Signal, ResolveSignal). This tries every
// plausible ingress path to resolve or reject one, by name, by invocation id
// and by awakeable-shaped ids for every signal index near the invocation's
// own awakeable, against real Restate 1.8.1. None may reach the waiter: a
// ResolveSignal from inside Restate afterwards must be the value it sees.
func TestNamedSignalNotResolvableFromIngress(t *testing.T) {
	if testing.Short() {
		t.Skip("signal probe needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	ing := testenv.RestateEndpoint(t, restate.Reflect(signalProbe{}))
	const name = "sandbox.probe-signal"

	var sent struct {
		InvocationID string `json:"invocationId"`
	}
	if err := ing.Send(ctx, "SignalProbe", "k", "Wait", name, &sent); err != nil {
		t.Fatalf("send Wait: %v", err)
	}
	var ids probeIDs
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if err := ing.Call(ctx, "SignalProbe", "k", "IDs", nil, &ids); err == nil && ids.Invocation != "" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if ids.Invocation == "" || ids.Invocation != sent.InvocationID {
		t.Fatalf("waiting invocation not visible (sent %q)", sent.InvocationID)
	}

	base := strings.TrimSuffix(ing.BaseURL, "/")
	inv := url.PathEscape(ids.Invocation)
	nm := url.PathEscape(name)
	var paths []string
	for _, verb := range []string{"resolve", "reject"} {
		paths = append(paths,
			"/restate/awakeables/"+nm+"/"+verb,
			"/restate/awakeables/"+inv+"/"+verb,
			"/restate/awakeables/"+inv+"/"+nm+"/"+verb,
			"/restate/awakeables/"+url.PathEscape(ids.Invocation+":"+name)+"/"+verb,
			"/restate/signals/"+inv+"/"+nm+"/"+verb,
			"/restate/signals/"+nm+"/"+verb,
			"/restate/signal/"+inv+"/"+nm+"/"+verb,
			"/restate/invocation/"+inv+"/signals/"+nm+"/"+verb,
			"/restate/invocation/"+inv+"/signal/"+nm+"/"+verb,
			"/restate/invocations/"+inv+"/signals/"+nm+"/"+verb,
			"/restate/invocation/"+inv+"/"+nm+"/"+verb,
		)
	}
	paths = append(paths,
		"/restate/invocation/"+inv+"/signal/"+nm,
		"/restate/invocation/"+inv+"/signals/"+nm,
		"/restate/signals/"+inv+"/"+nm,
	)
	// Awakeable-shaped ids: the invocation's prefix with every signal index
	// 0..64 (the awakeable endpoint addresses signals by index, never by name).
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(ids.Awakeable, "sign_1"))
	if err != nil || len(raw) < 4 {
		t.Fatalf("unexpected awakeable id shape (%d bytes)", len(raw))
	}
	prefix := raw[:len(raw)-4]
	own := binary.BigEndian.Uint32(raw[len(raw)-4:])
	t.Logf("awakeable id: %d prefix bytes, own signal index %d", len(prefix), own)
	for idx := uint32(0); idx <= 64; idx++ {
		if idx == own || builtinSignal(idx) {
			continue
		}
		b := append(append([]byte{}, prefix...), 0, 0, 0, 0)
		binary.BigEndian.PutUint32(b[len(prefix):], idx)
		id := url.PathEscape("sign_1" + base64.RawURLEncoding.EncodeToString(b))
		paths = append(paths, "/restate/awakeables/"+id+"/resolve", "/restate/awakeables/"+id+"/reject")
	}

	codes := map[int]int{}
	for _, p := range paths {
		for _, body := range []string{`"forged"`, `forged`} {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+p, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("probe request: %v", err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			codes[resp.StatusCode]++
		}
	}
	t.Logf("probe: %d requests over %d paths; status codes %v", 2*len(paths), len(paths), codes)

	// Give an accepted forged request time to land before checking.
	time.Sleep(2 * time.Second)
	if err := ing.Call(ctx, "SignalProbe", "k", "IDs", nil, &ids); err != nil {
		t.Fatalf("IDs: %v", err)
	}
	if ids.Outcome != "" {
		t.Fatalf("the waiter finished with %q before the in-Restate signal: an ingress path reached it", ids.Outcome)
	}
	if err := ing.Call(ctx, "SignalProbe", "k", "Ring", ringInput{Invocation: ids.Invocation, Name: name}, nil); err != nil {
		t.Fatalf("Ring: %v", err)
	}
	deadline = time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) && ids.Outcome == "" {
		time.Sleep(100 * time.Millisecond)
		if err := ing.Call(ctx, "SignalProbe", "k", "IDs", nil, &ids); err != nil {
			t.Fatalf("IDs: %v", err)
		}
	}
	if ids.Outcome != "signal:genuine" {
		t.Fatalf("the waiter saw %q, want the in-Restate signal", ids.Outcome)
	}
}

// builtinSignal reports the signal indices Restate reserves for itself (index
// 1 is the invocation's cancel signal; 0..16 are reserved, user awakeables
// start at 17). The named-signal probe skips them. TestKnownPlatformBehaviourAwakeableIndex1Cancels probes them one by one.
func builtinSignal(idx uint32) bool { return idx < 17 }

// craftedAwakeableID is an awakeable-shaped id for signal idx of the
// invocation whose own awakeable id is own.
func craftedAwakeableID(t *testing.T, own string, idx uint32) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(own, "sign_1"))
	if err != nil || len(raw) < 4 {
		t.Fatalf("unexpected awakeable id shape (%d bytes)", len(raw))
	}
	b := append([]byte{}, raw[:len(raw)-4]...)
	b = binary.BigEndian.AppendUint32(b, idx)
	return "sign_1" + base64.RawURLEncoding.EncodeToString(b)
}

// TestKnownPlatformBehaviourAwakeableIndex1Cancels pins a KNOWN PLATFORM
// BEHAVIOUR of Restate 1.8.1 (R3 Task 16c probe), not a feature of ours:
// signal index 1 is an invocation's built-in cancel signal, and the ingress
// awakeable endpoint addresses signals by index, so POSTing the
// awakeable-shaped id "sign_1" + <invocation id bytes> + <index 1> to
// /restate/awakeables/{id}/resolve or /reject cancels ANY invocation whose id
// the caller knows. Every other reserved index (0, 2..16) changes nothing and
// never reaches a named signal. If a Restate upgrade closes this, the test
// fails: revisit the edge mitigation (its own task) and this pin.
func TestKnownPlatformBehaviourAwakeableIndex1Cancels(t *testing.T) {
	if testing.Short() {
		t.Skip("signal probe needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	ing := testenv.RestateEndpoint(t, restate.Reflect(signalProbe{}))
	base := strings.TrimSuffix(ing.BaseURL, "/")
	for idx := uint32(0); idx < 17; idx++ {
		for _, verb := range []string{"resolve", "reject"} {
			key := fmt.Sprintf("k-%d-%s", idx, verb)
			var sent struct {
				InvocationID string `json:"invocationId"`
			}
			if err := ing.Send(ctx, "SignalProbe", key, "Wait", "sandbox.idx", &sent); err != nil {
				t.Fatalf("send Wait: %v", err)
			}
			var ids probeIDs
			for i := 0; i < 300 && ids.Awakeable == ""; i++ {
				_ = ing.Call(ctx, "SignalProbe", key, "IDs", nil, &ids)
				time.Sleep(50 * time.Millisecond)
			}
			id := craftedAwakeableID(t, ids.Awakeable, idx)
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/restate/awakeables/"+url.PathEscape(id)+"/"+verb, strings.NewReader(`"forged"`))
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			time.Sleep(500 * time.Millisecond)
			rows := testenv.RestateQuery(t, ing, "SELECT status, completion_result, completion_failure FROM sys_invocation WHERE id = '"+sent.InvocationID+"'")
			_ = ing.Call(ctx, "SignalProbe", key, "IDs", nil, &ids)
			t.Logf("index %2d %-7s: HTTP %d, invocation %v, outcome %q", idx, verb, resp.StatusCode, rows, ids.Outcome)
			if strings.HasPrefix(ids.Outcome, "signal:") {
				t.Errorf("index %d %s delivered a value to the named signal", idx, verb)
			}
			status, failure := "", ""
			if len(rows) == 1 {
				status, _ = rows[0]["status"].(string)
				failure = fmt.Sprint(rows[0]["completion_failure"])
			}
			cancelled := status == "completed" && strings.Contains(failure, "cancel")
			if idx == 1 && !cancelled {
				t.Errorf("index 1 %s through the ingress no longer cancels the invocation (status %q): the platform changed, revisit the mitigation", verb, status)
			}
			if idx != 1 && status != "running" {
				t.Errorf("index %d %s changed the invocation (status %q)", idx, verb, status)
			}
		}
	}
}
