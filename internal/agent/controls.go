package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// Controls is the runtime's view of the operator's kill switches: a live
// snapshot plus the signal that the first snapshot has loaded. Production
// supplies a controls.Watcher; a nil Controls means no switches are configured.
//
// Every decision a run makes from this view is evaluated inside a Restate step,
// so a replay sees the answer the original execution saw even if the operator
// has since removed the switch.
type Controls interface {
	Snapshot() controls.Snapshot
	Ready() <-chan struct{}
}

// The CUSTOM event name a run publishes the first time a switch affects it.
const controlAppliedName = "control.applied"

// controlApplied is the CUSTOM payload a client reads to show "an operator
// stopped X". A CUSTOM event's own discriminator is "name", so the stopped
// switch's name travels as "target" rather than repeating the key.
type controlApplied struct {
	Name   string        `json:"name"`
	Kind   controls.Kind `json:"kind"`
	Target string        `json:"target"`
	Scope  string        `json:"scope"`
	Reason string        `json:"reason"`
}

// appliedControl is one switch a journaled decision found. New says whether
// this is the first decision in the run that saw it, so the event is published
// once per switch.
type appliedControl struct {
	Key    string        `json:"key"`
	Kind   controls.Kind `json:"kind"`
	Name   string        `json:"name"`
	Scope  string        `json:"scope"`
	Reason string        `json:"reason"`
	New    bool          `json:"new,omitempty"`
}

// stopDecision is the journaled answer to one "is this stopped?" question.
type stopDecision struct {
	Stopped bool   `json:"stopped"`
	Scope   string `json:"scope,omitempty"`
	Reason  string `json:"reason,omitempty"`
	New     bool   `json:"new,omitempty"`
}

// hiddenDecision is the journaled answer to "which tools may this step offer?".
// Applied carries every switch that hid something, so the caller can publish
// control.applied once per switch outside the decision step.
type hiddenDecision struct {
	Hidden  []string         `json:"hidden,omitempty"`
	Applied []appliedControl `json:"applied,omitempty"`
}

// stopped evaluates Snapshot().Stopped inside a Restate step. It returns the
// switch in force (global or tenant), or false when nothing stops the target.
// The decision, including its expiry check against time.Now, is journaled: a
// replay returns the same answer after the switch has been removed.
func (d *durableRun) stopped(kind controls.Kind, name string) (controls.Switch, bool, error) {
	if d.w.Controls == nil {
		return controls.Switch{}, false, nil
	}
	key, err := controls.Key(kind, name, d.tenant)
	if err != nil {
		return controls.Switch{}, false, fmt.Errorf("agent: control key: %w", err)
	}

	decision, err := restate.Run(d.ctx, func(restate.RunContext) (stopDecision, error) {
		sw, ok := d.w.Controls.Snapshot().Stopped(kind, name, d.tenant, time.Now().UTC())
		if !ok {
			return stopDecision{}, nil
		}
		scope := "global"
		if sw.Tenant != "" {
			scope = "tenant"
		}
		return stopDecision{
			Stopped: true,
			Scope:   scope,
			Reason:  sw.Reason,
			New:     !d.appliedSwitch(key),
		}, nil
	})
	if err != nil {
		return controls.Switch{}, false, err
	}
	if !decision.Stopped {
		return controls.Switch{}, false, nil
	}

	applied := appliedControl{
		Key:    key,
		Kind:   kind,
		Name:   name,
		Scope:  decision.Scope,
		Reason: decision.Reason,
		New:    decision.New,
	}
	if decision.New {
		d.markApplied(key)
	}
	if err := d.publishControlApplied("", applied); err != nil {
		return controls.Switch{}, false, err
	}

	sw := controls.Switch{Kind: kind, Name: name, State: "stopped", Reason: decision.Reason}
	if decision.Scope == "tenant" {
		sw.Tenant = d.tenant
	}
	return sw, true, nil
}

// hiddenTools evaluates, in one journaled step, which of the registry's tools
// must not be offered on this model step: stopped tools and the tools of
// stopped skills. The hidden names are sorted so the decision is deterministic.
func (d *durableRun) hiddenTools(stepID string) ([]string, error) {
	if d.w.Controls == nil || d.w.Registry == nil {
		return nil, nil
	}

	decision, err := restate.Run(d.ctx, func(restate.RunContext) (hiddenDecision, error) {
		now := time.Now().UTC()
		snapshot := d.w.Controls.Snapshot()
		hidden := make(map[string]bool)
		applied := make([]appliedControl, 0)

		add := func(kind controls.Kind, name string, sw controls.Switch) error {
			key, err := controls.Key(kind, name, d.tenant)
			if err != nil {
				return fmt.Errorf("agent: control key: %w", err)
			}
			scope := "global"
			if sw.Tenant != "" {
				scope = "tenant"
			}
			applied = append(applied, appliedControl{
				Key:    key,
				Kind:   kind,
				Name:   name,
				Scope:  scope,
				Reason: sw.Reason,
				New:    !d.appliedSwitch(key),
			})
			return nil
		}

		for _, spec := range d.w.Registry.Specs() {
			sw, stopped := snapshot.Stopped(controls.KindTool, spec.Name, d.tenant, now)
			if !stopped {
				continue
			}
			hidden[spec.Name] = true
			if err := add(controls.KindTool, spec.Name, sw); err != nil {
				return hiddenDecision{}, err
			}
		}
		if d.skills != nil {
			for _, summary := range d.skills.List() {
				sw, stopped := snapshot.Stopped(controls.KindSkill, summary.Name, d.tenant, now)
				if !stopped {
					continue
				}
				skill, ok := d.skills.Get(summary.Name)
				if !ok {
					continue
				}
				for _, tool := range skill.AllowedTools {
					hidden[tool] = true
				}
				if err := add(controls.KindSkill, summary.Name, sw); err != nil {
					return hiddenDecision{}, err
				}
			}
		}

		names := make([]string, 0, len(hidden))
		for name := range hidden {
			names = append(names, name)
		}
		sort.Strings(names)
		return hiddenDecision{Hidden: names, Applied: applied}, nil
	})
	if err != nil {
		return nil, err
	}

	for _, applied := range decision.Applied {
		if applied.New {
			d.markApplied(applied.Key)
		}
		if err := d.publishControlApplied(stepID, applied); err != nil {
			return nil, err
		}
	}
	return decision.Hidden, nil
}

// mcpAuth is the tool router's authority for this run. The active skills are
// sorted so the mint decision is deterministic; the baseline and the stop
// function are the tenant's and the operator's current settings.
func (d *durableRun) mcpAuth() *tools.MCPAuth {
	names := make([]string, 0, len(d.active))
	for name := range d.active {
		names = append(names, name)
	}
	sort.Strings(names)
	return &tools.MCPAuth{
		Signer:        d.w.Signer,
		ActiveSkills:  names,
		BaselineTools: d.w.BaselineTools,
		Stopped:       d.toolStopped,
	}
}

// toolStopped is the tool router's own kill-switch check, just before a token
// is minted. It is deliberately a narrowing check: reading the live snapshot
// here can only refuse a token the journaled decision already allowed, never
// mint one the journaled decision refused. The tool name is the runtime's
// ("mcp_tools_fx_convert"); scope is agentgateway's server-side name, which a
// skill declares in allowed-tools.
func (d *durableRun) toolStopped(runtimeName, scope string) bool {
	if d.w.Controls == nil {
		return false
	}
	now := time.Now().UTC()
	snapshot := d.w.Controls.Snapshot()
	if _, stopped := snapshot.Stopped(controls.KindTool, runtimeName, d.tenant, now); stopped {
		return true
	}
	if d.w.Skills == nil {
		return false
	}
	for name := range d.active {
		skill, ok := d.w.Skills.Get(name)
		if !ok || !containsString(skill.AllowedTools, scope) {
			continue
		}
		if _, stopped := snapshot.Stopped(controls.KindSkill, name, d.tenant, now); stopped {
			return true
		}
	}
	return false
}

// checkRunStart refuses a run before any side effect when the first control
// snapshot has not loaded, or when every run of the tenant is stopped.
func (d *durableRun) checkRunStart() error {
	if d.w.Controls != nil {
		select {
		case <-d.w.Controls.Ready():
		default:
			return restate.ToTerminalError(errors.New("controls not loaded yet"))
		}
	}
	sw, stopped, err := d.stopped(controls.KindRuns, "")
	if err != nil {
		return err
	}
	if stopped {
		return restate.TerminalErrorf("runs are stopped for this tenant: %s", sw.Reason)
	}
	return nil
}

// checkModelStep refuses the model step when runs or this run's model are
// stopped. There is no fallback to another model.
func (d *durableRun) checkModelStep() error {
	if sw, stopped, err := d.stopped(controls.KindRuns, ""); err != nil {
		return err
	} else if stopped {
		return restate.TerminalErrorf("model stopped: %s", sw.Reason)
	}
	if sw, stopped, err := d.stopped(controls.KindModel, d.model); err != nil {
		return err
	} else if stopped {
		return restate.TerminalErrorf("model stopped: %s", sw.Reason)
	}
	return nil
}

// checkToolCall decides whether a tool call may run: activate_skill checks the
// named skill, every call checks its tool, and every call also checks the
// active skill that owns the tool. A refusal is a model-visible error result,
// with the operator's reason, and the tool is not invoked.
func (d *durableRun) checkToolCall(call llm.ToolCall) (string, bool, error) {
	if call.Name == "activate_skill" {
		var in struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(call.Arguments, &in) == nil && in.Name != "" {
			if sw, stopped, err := d.stopped(controls.KindSkill, in.Name); err != nil {
				return "", false, err
			} else if stopped {
				return "skill stopped by an operator: " + sw.Reason, true, nil
			}
			if d.skills != nil {
				if skill, ok := d.skills.Get(in.Name); ok {
					if image := skillSandboxImage(skill); image != "" && !d.imageAllowed(image) {
						return fmt.Sprintf("skill %q needs sandbox image %q, which this deployment does not provide", skill.Name, image), true, nil
					}
				}
			}
		}
	}
	if sw, stopped, err := d.stopped(controls.KindTool, call.Name); err != nil {
		return "", false, err
	} else if stopped {
		return "tool stopped by an operator: " + sw.Reason, true, nil
	}
	if sw, stopped, err := d.activeSkillStopped(call.Name); err != nil {
		return "", false, err
	} else if stopped {
		return "tool stopped by an operator: " + sw.Reason, true, nil
	}
	return "", false, nil
}

// operatorStopResult rewrites an error result from a call that an operator's
// switch aborted. The decision is journaled like every other switch decision,
// so a replay sees the same answer; a user /cancel resolves no switch and is
// left to the existing cancellation path.
func (d *durableRun) operatorStopResult(call llm.ToolCall, result tools.Result) (tools.Result, error) {
	if !result.IsError {
		return result, nil
	}
	sw, stopped, err := d.stopped(controls.KindTool, call.Name)
	if err != nil {
		return result, err
	}
	if !stopped {
		return result, nil
	}
	return tools.Result{IsError: true, Content: "tool stopped by an operator: " + sw.Reason}, nil
}

// activeSkillStopped reports a stopped skill that owns tool. A skill owns the
// tools it names in allowed-tools; a call to any of them was made because of
// the skill and inherits its stop.
func (d *durableRun) activeSkillStopped(tool string) (controls.Switch, bool, error) {
	if d.skills == nil || len(d.active) == 0 {
		return controls.Switch{}, false, nil
	}
	names := make([]string, 0, len(d.active))
	for name := range d.active {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		skill, ok := d.skills.Get(name)
		if !ok || !containsString(skill.AllowedTools, tool) {
			continue
		}
		sw, stopped, err := d.stopped(controls.KindSkill, name)
		if err != nil {
			return controls.Switch{}, false, err
		}
		if stopped {
			return sw, true, nil
		}
	}
	return controls.Switch{}, false, nil
}

// publishControlApplied journals the control.applied event. It is called for a
// switch already seen as well, so the journal's step sequence stays identical
// on replay; the closure inside the step publishes only the first time.
func (d *durableRun) publishControlApplied(stepID string, applied appliedControl) error {
	raw, err := encodePayload(controlApplied{
		Name:   controlAppliedName,
		Kind:   applied.Kind,
		Target: applied.Name,
		Scope:  applied.Scope,
		Reason: applied.Reason,
	})
	if err != nil {
		return fmt.Errorf("agent: encode control.applied: %w", err)
	}
	event := events.Event{
		Tenant:  d.tenant,
		RunID:   d.runID,
		StepID:  stepID,
		Type:    events.Custom,
		Payload: raw,
	}
	first := applied.New
	return restate.RunVoid(d.ctx, func(rc restate.RunContext) error {
		if !first {
			return nil
		}
		return d.w.Pub.Publish(rc, event)
	})
}

// appliedSwitch reports whether an earlier journaled decision already saw key.
func (d *durableRun) appliedSwitch(key string) bool { return d.applied[key] }

// markApplied remembers a switch whose control.applied event was published.
func (d *durableRun) markApplied(key string) {
	if d.applied == nil {
		d.applied = make(map[string]bool)
	}
	d.applied[key] = true
}

// markSkillActive remembers a successfully activated skill, so its tools can
// inherit its stop later in the run.
func (d *durableRun) markSkillActive(name string) {
	if d.active == nil {
		d.active = make(map[string]bool)
	}
	d.active[name] = true
}

// withoutTools returns specs without the named tools, preserving order. It
// returns a new slice so the caller's tool list is never mutated.
func withoutTools(specs []llm.ToolSpec, hidden []string) []llm.ToolSpec {
	if len(hidden) == 0 {
		return specs
	}
	drop := make(map[string]bool, len(hidden))
	for _, name := range hidden {
		drop[name] = true
	}
	out := make([]llm.ToolSpec, 0, len(specs))
	for _, spec := range specs {
		if drop[spec.Name] {
			continue
		}
		out = append(out, spec)
	}
	return out
}
