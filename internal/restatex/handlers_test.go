package restatex_test

import (
	"context"
	"errors"
	"testing"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// probe is a small object for the registration tests: Public answers the
// ingress, Private does not, and Broken always fails so its policy runs out.
type probe struct{}

func (probe) ServiceName() string { return "HandlersProbe" }

func (probe) Public(restate.ObjectContext) (string, error)  { return "public", nil }
func (probe) Private(restate.ObjectContext) (string, error) { return "private", nil }
func (probe) Broken(restate.ObjectContext) error            { return errors.New("probe: always fails") }

func probeDefinition() restate.ServiceDefinition {
	return restatex.Configure(restate.Reflect(probe{}), map[string]restatex.Handler{
		"Public":  {Public: true, Retry: restatex.KillReadAfterRetries()},
		"Private": {Retry: restatex.PauseAfterAnHour()},
		"Broken":  {Public: true, Retry: restatex.PauseAfter(10*time.Millisecond, 10*time.Millisecond, 2)},
	})
}

// TestConfigureSetsVisibilityAndPolicy: Configure states the ingress
// visibility of every listed handler (false for a public one, not unset) and
// its retry policy with an explicit end.
func TestConfigureSetsVisibilityAndPolicy(t *testing.T) {
	t.Parallel()
	def := probeDefinition()
	cases := map[string]struct {
		private bool
		onMax   restate.OnMaxAttempts
		max     int
	}{
		"Public":  {false, "KILL", 10},
		"Private": {true, "PAUSE", 70},
		"Broken":  {false, "PAUSE", 2},
	}
	for name, want := range cases {
		opts := def.Handlers()[name].GetOptions()
		if opts.IngressPrivate == nil {
			t.Errorf("%s: ingress visibility is not set", name)
		} else if *opts.IngressPrivate != want.private {
			t.Errorf("%s: ingress private = %v, want %v", name, *opts.IngressPrivate, want.private)
		}
		p := opts.InvocationRetryPolicy
		if p == nil || p.OnMaxAttempts == nil || p.MaxAttempts == nil {
			t.Fatalf("%s: retry policy %+v has no explicit end", name, p)
		}
		if *p.OnMaxAttempts != want.onMax || *p.MaxAttempts != want.max {
			t.Errorf("%s: on max = %s after %d attempts, want %s after %d", name, *p.OnMaxAttempts, *p.MaxAttempts, want.onMax, want.max)
		}
	}
}

// TestIngressRefusesPrivateHandler: against a real Restate server, the
// ingress answers a public handler and refuses a private one with a 4xx; the
// private one still answers a call from inside an invocation (the relay). An
// invocation that runs out of a pause policy shows in PausedInvocationsQuery.
func TestIngressRefusesPrivateHandler(t *testing.T) {
	ing := testenv.RestateEndpoint(t, probeDefinition(), testenv.Relay())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var got string
	if err := ing.Call(ctx, "HandlersProbe", "k", "Public", nil, &got); err != nil || got != "public" {
		t.Fatalf("Public through the ingress = %q, %v; want public", got, err)
	}
	err := ing.Call(ctx, "HandlersProbe", "k", "Private", nil, &got)
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status < 400 || httpErr.Status > 499 {
		t.Fatalf("Private through the ingress = %v, want a 4xx refusal", err)
	}
	got = ""
	if err := testenv.RelayCall(ctx, ing, testenv.RelayObject, "HandlersProbe", "k", "Private", nil, &got); err != nil || got != "private" {
		t.Fatalf("Private through the relay = %q, %v; want private", got, err)
	}

	if err := ing.Send(ctx, "HandlersProbe", "k", "Broken", nil, nil); err != nil {
		t.Fatalf("send Broken: %v", err)
	}
	deadline := time.Now().Add(time.Minute)
	for {
		rows := testenv.RestateQuery(t, ing, restatex.PausedInvocationsQuery)
		for _, r := range rows {
			if r["target_service_name"] == "HandlersProbe" && r["target_handler_name"] == "Broken" {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("Broken never showed as paused; rows %v", rows)
		}
		time.Sleep(500 * time.Millisecond)
	}
}
