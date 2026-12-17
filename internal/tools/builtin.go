package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/skills"
)

// Builtins returns the tools that need no sandbox: progressive skill
// disclosure and the agent's visible plan.
func Builtins() []Tool {
	return []Tool{
		newTool(
			"activate_skill",
			"Load a skill's instructions and the list of files it ships. Use the skill name from the catalog; read a file with read_skill_file.",
			`{
  "type": "object",
  "properties": {
    "name": {"type": "string", "description": "Skill name from the catalog."}
  },
  "required": ["name"],
  "additionalProperties": false
}`,
			// Sandbox kind: activating copies the skill's files into the
			// sandbox, which is a durable call that must not run inside a
			// journaled local step.
			KindSandbox,
			activateSkill,
		),
		newTool(
			"read_skill_file",
			"Read one file that ships with an activated skill. The path is relative to the skill's directory.",
			`{
  "type": "object",
  "properties": {
    "name": {"type": "string", "description": "Skill name."},
    "path": {"type": "string", "description": "File path relative to the skill directory."}
  },
  "required": ["name", "path"],
  "additionalProperties": false
}`,
			KindLocal,
			readSkillFile,
		),
		newTool(
			"update_plan",
			"Replace the visible task plan. Use it to show what you are doing and what remains; each item is pending, in_progress or done.",
			`{
  "type": "object",
  "properties": {
    "items": {
      "type": "array",
      "description": "The full plan, in display order.",
      "items": {
        "type": "object",
        "properties": {
          "title": {"type": "string"},
          "status": {"type": "string", "enum": ["pending", "in_progress", "done"]}
        },
        "required": ["title", "status"],
        "additionalProperties": false
      }
    }
  },
  "required": ["items"],
  "additionalProperties": false
}`,
			KindLocal,
			updatePlan,
		),
	}
}

// activateSkill returns a skill's body and file list inside a tag the model
// can recognise. The catalog validates the name, and Files only lists regular
// files below that skill's directory, so neither half can reach another
// skill.
// skillsDir is where activate_skill stages a skill's files in the workspace.
// The skill body refers to them as /workspace/.skills/<name>/<file>.
const skillsDir = ".skills/"

func activateSkill(ctx context.Context, env Env, args json.RawMessage) (Result, error) {
	var in struct {
		Name string `json:"name"`
	}
	if res, ok := decode(args, &in); !ok {
		return res, nil
	}
	if env.Skills == nil {
		return Result{IsError: true, Content: "unknown skill: " + in.Name}, nil
	}
	skill, ok := env.Skills.Get(in.Name)
	if !ok {
		return Result{IsError: true, Content: "unknown skill: " + in.Name}, nil
	}
	files, err := env.Skills.Files(skill.Name)
	if err != nil {
		return Result{}, fmt.Errorf("tools: activate_skill: %w", err)
	}

	// Stage the skill's files so its scripts can run in the sandbox. Without a
	// sandbox (a run that has none) the instructions are still returned.
	if env.Sandbox != nil {
		if err := StageSkill(ctx, env.Sandbox, env.Skills, skill.Name); err != nil {
			var refusal *SandboxRefusal
			if errors.As(err, &refusal) {
				return Result{IsError: true, Content: refusal.Msg}, nil
			}
			return Result{}, fmt.Errorf("tools: activate_skill: %w", err)
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "<skill name=%q>%s\nFiles (copied to /workspace/%s%s/):\n", skill.Name, skill.Body, skillsDir, skill.Name)
	for i, file := range files {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString("- " + file)
	}
	b.WriteString("</skill>")
	return Result{Content: b.String()}, nil
}

// StageSkill copies every file a skill ships to /workspace/.skills/<name>/ in
// sb. activate_skill calls it, and the run calls it again for each active
// skill whenever its sandbox is recreated, because archives never carry the
// staging directory. A refusal from the sandbox is returned as the
// *SandboxRefusal it is.
func StageSkill(ctx context.Context, sb Sandbox, catalog *skills.Catalog, name string) error {
	files, err := catalog.Files(name)
	if err != nil {
		return fmt.Errorf("stage skill %s: %w", name, err)
	}
	for _, file := range files {
		data, err := catalog.ReadFile(name, file)
		if err != nil {
			return fmt.Errorf("stage skill %s: read %s: %w", name, file, err)
		}
		if err := sb.WriteFile(ctx, skillsDir+name+"/"+file, data); err != nil {
			var refusal *SandboxRefusal
			if errors.As(err, &refusal) {
				return err
			}
			return fmt.Errorf("stage skill %s: write %s: %w", name, file, err)
		}
	}
	return nil
}

// readSkillFile returns one resource of a skill. Every path refusal is the
// same message: telling the model why a path was refused describes the host
// filesystem, and it may try again.
func readSkillFile(_ context.Context, env Env, args json.RawMessage) (Result, error) {
	var in struct {
		Name string `json:"name"`
		Path string `json:"path"`
	}
	if res, ok := decode(args, &in); !ok {
		return res, nil
	}
	if env.Skills == nil {
		return Result{IsError: true, Content: "unknown skill: " + in.Name}, nil
	}
	data, err := env.Skills.ReadFile(in.Name, in.Path)
	if err != nil {
		if errors.Is(err, skills.ErrPathEscape) {
			return Result{IsError: true, Content: "path not allowed"}, nil
		}
		return Result{IsError: true, Content: "read skill file: " + err.Error()}, nil
	}
	return Result{Content: string(data)}, nil
}

// planItem is one entry of the visible plan.
type planItem struct {
	Title  string `json:"title"`
	Status string `json:"status"`
}

// updatePlan publishes the whole plan as a STATE_SNAPSHOT. The UI replaces its
// view rather than patching it, so the payload is the complete list in the
// order the model sent it.
func updatePlan(ctx context.Context, env Env, args json.RawMessage) (Result, error) {
	var in struct {
		Items []planItem `json:"items"`
	}
	if res, ok := decode(args, &in); !ok {
		return res, nil
	}
	for _, item := range in.Items {
		switch item.Status {
		case "pending", "in_progress", "done":
		default:
			return Result{IsError: true, Content: "invalid plan status: " + item.Status}, nil
		}
	}

	items := in.Items
	if items == nil {
		items = []planItem{}
	}
	payload, err := json.Marshal(struct {
		Plan []planItem `json:"plan"`
	}{Plan: items})
	if err != nil {
		return Result{}, fmt.Errorf("tools: update_plan: encode: %w", err)
	}

	if env.Events == nil {
		return Result{}, errors.New("tools: update_plan: no event publisher configured")
	}
	event := events.Event{
		TenantKey: env.TenantKey,
		RunID:     env.RunID,
		StepID:    env.StepID,
		Type:      events.StateSnapshot,
		Payload:   payload,
	}
	if err := env.Events.Publish(ctx, event); err != nil {
		return Result{}, fmt.Errorf("tools: update_plan: publish: %w", err)
	}
	return Result{Content: "plan updated"}, nil
}
