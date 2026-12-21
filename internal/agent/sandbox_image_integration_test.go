package agent_test

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/nats-io/nats.go/jetstream"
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

// imageCatalog is one skill that declares the docs sandbox image and ships a
// script, so activating it stages a file and forces a sandbox to exist before
// the next sandbox tool call.
func imageCatalog(t *testing.T, image string) *skills.Catalog {
	t.Helper()
	doc := "---\nname: docs-skill\ndescription: Convert and read documents.\nmetadata:\n  x-runtime.sandbox.image: " + image + "\n---\nDOCS-SKILL-BODY\n"
	catalog, err := skills.LoadCatalog(fstest.MapFS{
		"docs-skill/SKILL.md":  &fstest.MapFile{Data: []byte(doc)},
		"docs-skill/run.sh":    &fstest.MapFile{Data: []byte("echo docs\n")},
		"docs-skill/notes.txt": &fstest.MapFile{Data: []byte("kept\n")},
	})
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	return catalog
}

// imageRun is one run started with a configured sandbox-image allowlist.
type imageRun struct {
	ing   *restatex.Ingress
	js    jetstream.JetStream
	runID string
	ctx   context.Context
	t     *testing.T
}

// startImageRun runs the agent with the tools and sandbox images a skill-image
// test needs. It returns the ingress so the test can read the session's
// assignment after the run.
func startImageRun(
	t *testing.T,
	catalog *skills.Catalog,
	images []string,
	image string,
	in agent.SendInput,
	response func(n int32) []string,
) *imageRun {
	t.Helper()
	return startImageRunOpts(t, catalog, images, image, imageRunOpts{}, in, response)
}

// imageRunOpts are the optional settings of an image run.
type imageRunOpts struct {
	// imageTools is the deployment's per-image tool descriptions.
	imageTools map[string]string
	// onIngress receives the ingress before the run starts, so a scripted
	// model response can act on the sandbox session between tool calls.
	onIngress func(ing *restatex.Ingress)
}

// startImageRunOpts is startImageRun with optional settings.
func startImageRunOpts(
	t *testing.T,
	catalog *skills.Catalog,
	images []string,
	image string,
	opts imageRunOpts,
	in agent.SendInput,
	response func(n int32) []string,
) *imageRun {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)

	nc, js := testenv.NATS(t)
	llmSrv := scriptedLiteLLM(t, response)
	w := &agent.RunWorkflow{
		Issuers:       anyIssuer{},
		LLM:           llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:         "test-model",
		Models:        []string{"test-model"},
		Image:         image,
		SandboxImages: images,
		ImageTools:    opts.imageTools,
		MaxSteps:      5,
		Registry:      tools.NewRegistry(append(tools.Builtins(), tools.SandboxTools()...)...),
		Skills:        catalog,
		Pub:           events.NewPublisher(js),
		Audit:         js,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)
	if opts.onIngress != nil {
		opts.onIngress(&ing)
	}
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
	return &imageRun{ing: &ing, js: js, runID: out.RunID, ctx: ctx, t: t}
}

// output waits for the run to finish.
func (r *imageRun) output() agent.RunOutput {
	r.t.Helper()
	var out agent.RunOutput
	if err := waitWorkflowOutput(r.ctx, r.t, r.ing, r.runID, &out); err != nil {
		r.t.Fatalf("WorkflowOutput: %v", err)
	}
	return out
}

// TestSkillChoosesSandboxImage proves activating a skill that declares the docs
// image makes the next sandbox tool's Ensure request and session assignment use
// docs, tells the model about the switch once, and records the image in the
// audit record.
func TestSkillChoosesSandboxImage(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}

	r := startImageRun(t, imageCatalog(t, "docs"), []string{"base", "docs"}, "base",
		agent.SendInput{
			Tenant: "t1",
			User:   "u1",
			Space:  "sp1",
			Roles:  []string{"member"},
			Skills: []authn.SkillRef{{Name: "docs-skill", Hash: "sha256:docs"}},
		}, func(n int32) []string {
			switch n {
			case 1:
				// A sandbox on the default image exists before the skill
				// switches it; without one there is nothing to switch.
				return toolCall("bash", `{"code":"echo warm"}`)
			case 2:
				return toolCall("activate_skill", `{"name":"docs-skill"}`)
			case 3:
				return toolCall("list_files", `{}`)
			default:
				return text("done")
			}
		})

	out := r.output()
	const notice = `The sandbox switches to image "docs": files are kept, Python variables are reset.`
	if !messagesContain(out.Messages, notice) {
		t.Errorf("the model did not see the switch notice: %+v", out.Messages)
	}

	var a session.AssignmentView
	sid := testSandboxID("t1", "s1")
	if err := r.ing.Call(r.ctx, "SandboxSession", sid, "GetAssignment", nil, &a); err != nil {
		t.Fatalf("GetAssignment: %v", err)
	}
	if a.Status != session.StatusActive {
		t.Fatalf("assignment status = %q, want active", a.Status)
	}
	if a.Image != "docs" {
		t.Errorf("assignment image = %q, want docs: the next sandbox tool did not request the skill's image", a.Image)
	}

	rec, _ := waitAuditRecord(r.ctx, t, r.js, testTenantKey("t1"), r.runID)
	if rec.Sandbox == nil {
		t.Fatal("audit record has no sandbox")
	}
	if rec.Image != "docs" {
		t.Errorf("audit image = %q, want docs", rec.Image)
	}
}

// TestSkillImageNotAllowedRefused proves a skill whose image is not in the
// deployment's allowlist is refused with the exact model-visible error and no
// sandbox is created.
func TestSkillImageNotAllowedRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}

	r := startImageRun(t, imageCatalog(t, "docs"), []string{"base"}, "base",
		agent.SendInput{
			Tenant: "t1",
			User:   "u1",
			Space:  "sp1",
			Roles:  []string{"member"},
			Skills: []authn.SkillRef{{Name: "docs-skill", Hash: "sha256:docs"}},
		}, func(n int32) []string {
			if n == 1 {
				return toolCall("activate_skill", `{"name":"docs-skill"}`)
			}
			return text("done")
		})

	out := r.output()
	want := `skill "docs-skill" needs sandbox image "docs", which this deployment does not provide`
	if !messagesContain(out.Messages, want) {
		t.Errorf("the model did not see %q: %+v", want, out.Messages)
	}

	var a session.AssignmentView
	sid := testSandboxID("t1", "s1")
	if err := r.ing.Call(r.ctx, "SandboxSession", sid, "GetAssignment", nil, &a); err != nil {
		t.Fatalf("GetAssignment: %v", err)
	}
	if a.Status != "" || a.NodeID != "" {
		t.Errorf("assignment = %+v, want no sandbox created for a refused image", a)
	}
}

// TestDefaultImageWithoutSkill proves a run with no declared image uses the
// deployment's default (which is not necessarily "base").
func TestDefaultImageWithoutSkill(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}

	r := startImageRun(t, nil, []string{"base", "docs"}, "docs",
		agent.SendInput{Tenant: "t1", User: "u1"}, func(n int32) []string {
			if n == 1 {
				return toolCall("bash", `{"code":`+strconv.Quote("echo hi")+`}`)
			}
			return text("done")
		})

	r.output()
	var a session.AssignmentView
	sid := testSandboxID("t1", "s1")
	if err := r.ing.Call(r.ctx, "SandboxSession", sid, "GetAssignment", nil, &a); err != nil {
		t.Fatalf("GetAssignment: %v", err)
	}
	if a.Status != session.StatusActive {
		t.Fatalf("assignment status = %q, want active", a.Status)
	}
	if a.Image != "docs" {
		t.Errorf("assignment image = %q, want the deployment default docs", a.Image)
	}
}

// TestActivateSkillShowsImageTools proves activating a skill that switches the
// run to another image shows the model that image's tool description, and that
// a skill on the run's own image appends nothing.
func TestActivateSkillShowsImageTools(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	descs := map[string]string{
		"base": "BASE-TOOLS: python3, git",
		"docs": "DOCS-TOOLS: office2pdf, pandoc",
	}
	activate := func(n int32) []string {
		if n == 1 {
			return toolCall("activate_skill", `{"name":"docs-skill"}`)
		}
		return text("done")
	}
	in := agent.SendInput{
		Tenant: "t1",
		User:   "u1",
		Space:  "sp1",
		Roles:  []string{"member"},
		Skills: []authn.SkillRef{{Name: "docs-skill", Hash: "sha256:docs"}},
	}

	t.Run("other image", func(t *testing.T) {
		r := startImageRunOpts(t, imageCatalog(t, "docs"), []string{"base", "docs"}, "base", imageRunOpts{imageTools: descs}, in, activate)
		out := r.output()
		want := "\n\nSandbox image \"docs\" provides:\n" + descs["docs"]
		if !messagesContain(out.Messages, want) {
			t.Errorf("the activation result does not contain %q: %+v", want, out.Messages)
		}
	})

	t.Run("same image", func(t *testing.T) {
		r := startImageRunOpts(t, imageCatalog(t, "base"), []string{"base", "docs"}, "base", imageRunOpts{imageTools: descs}, in, activate)
		out := r.output()
		if !messagesContain(out.Messages, "DOCS-SKILL-BODY") {
			t.Fatalf("the skill was not activated: %+v", out.Messages)
		}
		for _, absent := range []string{"provides:", descs["base"]} {
			if messagesContain(out.Messages, absent) {
				t.Errorf("the activation result on the run's own image contains %q: %+v", absent, out.Messages)
			}
		}
	})
}

// scriptCatalog is one skill on image that ships scripts/x.sh.
func scriptCatalog(t *testing.T, image string) *skills.Catalog {
	t.Helper()
	doc := "---\nname: script-skill\ndescription: Runs a script.\nmetadata:\n  x-runtime.sandbox.image: " + image + "\n---\nSCRIPT-SKILL-BODY\n"
	catalog, err := skills.LoadCatalog(fstest.MapFS{
		"script-skill/SKILL.md":     &fstest.MapFile{Data: []byte(doc)},
		"script-skill/scripts/x.sh": &fstest.MapFile{Data: []byte("echo x\n")},
	})
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	return catalog
}

// skillFileCheck is a bash call that reports whether the skill's script is
// staged in the current sandbox.
var skillFileCheck = toolCall("bash", `{"code":`+strconv.Quote(
	"test -f .skills/script-skill/scripts/x.sh && echo SKILL-FILE-PRESENT || echo SKILL-FILE-MISSING")+`}`)

// toolContents is every tool message's content, in order.
func toolContents(messages []llm.Message) []string {
	var out []string
	for _, m := range messages {
		if m.Role == "tool" {
			out = append(out, m.Content)
		}
	}
	return out
}

var scriptSkillInput = agent.SendInput{
	Tenant: "t1",
	User:   "u1",
	Space:  "sp1",
	Roles:  []string{"member"},
	Skills: []authn.SkillRef{{Name: "script-skill", Hash: "sha256:script"}},
}

// TestSkillFilesPresentAfterImageSwitch proves a skill on another image has
// its files in the sandbox of that image: activation stages them after the
// image is chosen, so the switch does not leave them behind.
func TestSkillFilesPresentAfterImageSwitch(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}

	r := startImageRun(t, scriptCatalog(t, "docs"), []string{"base", "docs"}, "base", scriptSkillInput,
		func(n int32) []string {
			switch n {
			case 1:
				// A sandbox on the default image exists before the skill
				// switches it.
				return toolCall("bash", `{"code":"echo warm"}`)
			case 2:
				return toolCall("activate_skill", `{"name":"script-skill"}`)
			case 3:
				return skillFileCheck
			default:
				return text("done")
			}
		})

	out := r.output()
	contents := toolContents(out.Messages)
	if len(contents) != 3 || !strings.Contains(contents[2], "SKILL-FILE-PRESENT") {
		t.Errorf("the skill's script is not in the switched sandbox: %q", contents)
	}

	var a session.AssignmentView
	if err := r.ing.Call(r.ctx, "SandboxSession", testSandboxID("t1", "s1"), "GetAssignment", nil, &a); err != nil {
		t.Fatalf("GetAssignment: %v", err)
	}
	if a.Image != "docs" {
		t.Errorf("assignment image = %q, want docs", a.Image)
	}
}

// TestSkillFilesRestagedAfterRecreate proves a skill active in a run has its
// files staged again when the run's sandbox is destroyed and recreated between
// two tool calls of the same run.
func TestSkillFilesRestagedAfterRecreate(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}

	var ing *restatex.Ingress
	sid := testSandboxID("t1", "s1")
	r := startImageRunOpts(t, scriptCatalog(t, "base"), []string{"base", "docs"}, "base",
		imageRunOpts{onIngress: func(i *restatex.Ingress) { ing = i }}, scriptSkillInput,
		func(n int32) []string {
			switch n {
			case 1:
				return toolCall("activate_skill", `{"name":"script-skill"}`)
			case 2:
				return skillFileCheck
			case 3:
				// The sandbox goes away between two tool calls of the run.
				if err := testenv.RelayCall(context.Background(), ing, testenv.RelayObject, "SandboxSession", sid, "Destroy", nil, nil); err != nil {
					t.Errorf("Destroy: %v", err)
				}
				return skillFileCheck
			default:
				return text("done")
			}
		})

	out := r.output()
	contents := toolContents(out.Messages)
	if len(contents) != 3 {
		t.Fatalf("tool results = %q, want 3", contents)
	}
	if !strings.Contains(contents[1], "SKILL-FILE-PRESENT") {
		t.Errorf("the skill's script is missing before the recreate: %q", contents[1])
	}
	if !strings.Contains(contents[2], "SKILL-FILE-PRESENT") {
		t.Errorf("the skill's script is missing after the sandbox was recreated: %q", contents[2])
	}

	var a session.AssignmentView
	if err := r.ing.Call(r.ctx, "SandboxSession", sid, "GetAssignment", nil, &a); err != nil {
		t.Fatalf("GetAssignment: %v", err)
	}
	if a.Gen < 2 {
		t.Errorf("assignment gen = %d, want a recreated sandbox (gen >= 2)", a.Gen)
	}
}
