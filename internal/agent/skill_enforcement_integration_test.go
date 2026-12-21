package agent_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/sandbox/node"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// twoSkillCatalog is a catalog with one skill the run token names and one it
// does not. The marker makes a test able to prove a refused body never reached
// the model.
func twoSkillCatalog(t *testing.T) *skills.Catalog {
	t.Helper()
	catalog, err := skills.LoadCatalog(fstest.MapFS{
		"allowed/SKILL.md": &fstest.MapFile{Data: []byte(`---
name: allowed
description: The skill this run token allows.
---
ALLOWED-SKILL-BODY
`)},
		"hidden/SKILL.md": &fstest.MapFile{Data: []byte(`---
name: hidden
description: The skill this run token does not allow.
---
HIDDEN-SKILL-BODY
`)},
	})
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	return catalog
}

// promptRecordingLiteLLM answers the nth completion with the script's chunks and
// records the system prompt of every request.
func promptRecordingLiteLLM(t *testing.T, response func(n int32) []string) (*httptest.Server, func() []string) {
	t.Helper()
	var (
		mu      sync.Mutex
		prompts []string
		calls   atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		for _, m := range body.Messages {
			if m.Role == "system" {
				prompts = append(prompts, m.Content)
			}
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, response(calls.Add(1))...)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), prompts...)
	}
}

// skillRun is one started run and its recorded model prompts.
type skillRun struct {
	ing     *restatex.Ingress
	runID   string
	prompts func() []string
	ctx     context.Context
	t       *testing.T
}

// startSkillRun runs the agent against a catalog with a scripted model. It
// gives the run a real sandbox so activate_skill can stage the skill's files.
func startSkillRun(
	t *testing.T,
	catalog *skills.Catalog,
	in agent.SendInput,
	response func(n int32) []string,
) *skillRun {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)

	nc, js := testenv.NATS(t)
	llmSrv, prompts := promptRecordingLiteLLM(t, response)
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		MaxSteps: 5,
		Registry: tools.NewRegistry(tools.Builtins()...),
		Skills:   catalog,
		Pub:      events.NewPublisher(js),
		Audit:    js,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)
	startDaemon(ctx, t, nc, js, node.Config{NodeID: "n1", Capacity: 2})
	waitForNode(ctx, t, js, "n1")
	startBridge(ctx, t, js, nc, bridgeIngress(&ing), events.NewPublisher(js))

	in.Messages = userMessages("go")
	var out agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), in), &out); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if out.RunID == "" {
		t.Fatal("Send returned an empty run id")
	}
	return &skillRun{ing: &ing, runID: out.RunID, prompts: prompts, ctx: ctx, t: t}
}

// output waits for the run to finish and returns its output.
func (r *skillRun) output() agent.RunOutput {
	r.t.Helper()
	var out agent.RunOutput
	if err := waitWorkflowOutput(r.ctx, r.t, r.ing, r.runID, &out); err != nil {
		r.t.Fatalf("WorkflowOutput: %v", err)
	}
	return out
}

// TestSkillNotInTokenRefused proves activate_skill refuses a skill that exists
// in the configured catalog but is not in the run token: the refusal is a tool
// error the model reads, and the skill's body never reaches it.
func TestSkillNotInTokenRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}

	r := startSkillRun(t, twoSkillCatalog(t), agent.SendInput{
		Tenant: "t1",
		User:   "u1",
		Space:  "sp1",
		Roles:  []string{"member"},
		Skills: []authn.SkillRef{{Name: "allowed", Hash: "sha256:allowed"}},
	}, func(n int32) []string {
		if n == 1 {
			return toolCall("activate_skill", `{"name":"hidden"}`)
		}
		return text("done")
	})

	out := r.output()
	if !messagesContain(out.Messages, "unknown skill: hidden") {
		t.Errorf("the model did not see the refusal: %+v", out.Messages)
	}
	if messagesContain(out.Messages, "HIDDEN-SKILL-BODY") {
		t.Errorf("a skill outside the run token reached the model: %+v", out.Messages)
	}
}

// TestCatalogLimitedToTokenSkills proves the catalogue in the system prompt is
// exactly the run token's skills, and activating one of them still works.
func TestCatalogLimitedToTokenSkills(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}

	r := startSkillRun(t, twoSkillCatalog(t), agent.SendInput{
		Tenant: "t1",
		User:   "u1",
		Space:  "sp1",
		Roles:  []string{"member"},
		Skills: []authn.SkillRef{{Name: "allowed", Hash: "sha256:allowed"}},
	}, func(n int32) []string {
		if n == 1 {
			return toolCall("activate_skill", `{"name":"allowed"}`)
		}
		return text("done")
	})

	out := r.output()
	if !messagesContain(out.Messages, "ALLOWED-SKILL-BODY") {
		t.Errorf("the allowed skill's body did not reach the model: %+v", out.Messages)
	}
	prompts := r.prompts()
	if len(prompts) == 0 {
		t.Fatal("the model received no system prompt")
	}
	system := prompts[0]
	if !strings.Contains(system, "allowed") {
		t.Errorf("the system prompt does not list the token's skill:\n%s", system)
	}
	if strings.Contains(system, "hidden") {
		t.Errorf("the system prompt lists a skill outside the token:\n%s", system)
	}
}
