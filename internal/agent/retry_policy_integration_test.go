package agent_test

import (
	"encoding/json"
	"testing"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestRunRetryPolicyRegistered (Kin, stuck reloads): the Run handler is
// registered with its invocation retry policy: 1 s doubling to 5 minutes,
// killed after 2340 attempts (about 8 days and 1 hour: maximum run life,
// abandon margin and a day).
func TestRunRetryPolicyRegistered(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}
	ing := testenv.RestateEndpoint(t, restate.Reflect(&agent.RunWorkflow{}).ConfigureHandler("Run", agent.RunInvocationRetryPolicy()))
	raw := testenv.RestateAdminGet(t, ing, "/services/Run")
	type policy struct {
		InitialInterval string  `json:"initial_interval"`
		Factor          float64 `json:"exponentiation_factor"`
		MaxAttempts     *int    `json:"max_attempts"`
		MaxInterval     string  `json:"max_interval"`
		OnMaxAttempts   string  `json:"on_max_attempts"`
	}
	var svc struct {
		Handlers []struct {
			Name        string `json:"name"`
			RetryPolicy policy `json:"retry_policy"`
		} `json:"handlers"`
	}
	if err := json.Unmarshal(raw, &svc); err != nil {
		t.Fatalf("decode service: %v", err)
	}
	for _, h := range svc.Handlers {
		if h.Name != "Run" {
			continue
		}
		p := h.RetryPolicy
		if p.InitialInterval != "1s" || p.Factor != 2 || p.MaxAttempts == nil || *p.MaxAttempts != 2340 ||
			p.MaxInterval != "5m" || p.OnMaxAttempts != "Kill" {
			t.Fatalf("Run retry policy = %+v (max attempts %v), want 1s x2 to 5m, 2340 attempts, Kill", p, p.MaxAttempts)
		}
		return
	}
	t.Fatal("the Run handler is not registered")
}
