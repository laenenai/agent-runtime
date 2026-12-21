package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"sort"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/tools"
)

const (
	// stopAppStopped is the run outcome of an app-signed kill switch.
	stopAppStopped = "stopped_by_app"
	// stopControlsUnavailable is the run outcome when the app-control records
	// could not be read at a step; the run stops rather than proceeding blind.
	stopControlsUnavailable = "controls_unavailable"
	// appControlCheckTimeout bounds one authoritative app-control KV read.
	appControlCheckTimeout = 2 * time.Second
	// cancelCheckAttempts and cancelCheckRetry bound the run's retries of one
	// authoritative cancel read before it stops as controls_unavailable.
	cancelCheckAttempts = 3
	cancelCheckRetry    = 500 * time.Millisecond
	// appControlUntrustedSource labels the stop reason shown to the model.
	appControlUntrustedSource = "app-control"
)

// AppControlStore is the authoritative app-control reader a run consults: stop
// checks and the per-mjti cancel check. *appcontrols.Store implements it.
type AppControlStore interface {
	CheckRun(ctx context.Context, sc appcontrols.RunScope, now time.Time) (appcontrols.Stop, bool, error)
	StoppedTools(ctx context.Context, sc appcontrols.RunScope, tools []string, now time.Time) ([]string, appcontrols.Stop, bool, error)
	Cancelled(ctx context.Context, tk tenancy.Key, at, mjti string, now time.Time) (bool, error)
	Ended(ctx context.Context, issuer tenancy.IssuerKey, at string) (bool, error)
}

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
	key, err := controls.Key(kind, name, d.tenantKey)
	if err != nil {
		return controls.Switch{}, false, fmt.Errorf("agent: control key: %w", err)
	}

	decision, err := restate.Run(d.ctx, func(restate.RunContext) (stopDecision, error) {
		sw, ok := d.w.Controls.Snapshot().Stopped(kind, name, d.tenantKey, time.Now().UTC())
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
		sw.Tenant = d.tenantKey.String()
	}
	return sw, true, nil
}

// hiddenTools evaluates, in journaled steps, which of the registry's tools
// must not be offered on this model step: operator-stopped tools, the tools of
// operator-stopped skills, and app-stopped tools. The hidden names are sorted
// so the decision is deterministic.
func (d *durableRun) hiddenTools(stepID string) ([]string, error) {
	if d.w.Registry == nil {
		return nil, nil
	}
	hiddenSet := make(map[string]bool)
	if d.w.Controls != nil {
		decision, err := restate.Run(d.ctx, func(restate.RunContext) (hiddenDecision, error) {
			now := time.Now().UTC()
			snapshot := d.w.Controls.Snapshot()
			hidden := make(map[string]bool)
			applied := make([]appliedControl, 0)

			add := func(kind controls.Kind, name string, sw controls.Switch) error {
				key, err := controls.Key(kind, name, d.tenantKey)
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
				sw, stopped := snapshot.Stopped(controls.KindTool, spec.Name, d.tenantKey, now)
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
					sw, stopped := snapshot.Stopped(controls.KindSkill, summary.Name, d.tenantKey, now)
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
		for _, name := range decision.Hidden {
			hiddenSet[name] = true
		}
	}
	if d.w.AppControls != nil {
		names := d.registryToolNames()
		decision, err := d.checkAppTools(d.appRunScope(names, nil), names)
		if err != nil {
			return nil, err
		}
		if decision.Unavailable {
			return nil, &appStop{reason: stopControlsUnavailable}
		}
		if decision.Stopped {
			return nil, &appStop{reason: stopAppStopped}
		}
		for _, name := range decision.Hidden {
			hiddenSet[name] = true
		}
	}
	names := make([]string, 0, len(hiddenSet))
	for name := range hiddenSet {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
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
		// A nil keyer refuses every MCP call (fail closed).
		IdempotencyKeys: d.w.MCPKeys,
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
	if _, stopped := snapshot.Stopped(controls.KindTool, runtimeName, d.tenantKey, now); stopped {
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
		if _, stopped := snapshot.Stopped(controls.KindSkill, name, d.tenantKey, now); stopped {
			return true
		}
	}
	return false
}

// appControlDecision is the journaled answer to one app-control check.
type appControlDecision struct {
	Stop        appcontrols.Stop
	Stopped     bool
	Unavailable bool
}

// appRunScope is the set of app-control targets this run is currently subject
// to. Space is read from the thread's current settings at the check, never from
// the run record's start-time copy (R4-4); a settings read failure leaves
// SpaceKnown false so CheckRun fails closed. extraTools and extraSkills narrow
// or widen the check for one step.
func (d *durableRun) appRunScope(extraTools []string, extraSkills []appcontrols.SkillRef) appcontrols.RunScope {
	at := d.threadID
	if d.appThread && d.startedSettings.Thread != "" && at == d.startedSettings.Thread {
		at = appauth.InternalThreadID(d.startedSettings.Iss, at)
	}
	space := d.space
	spaceKnown := true
	if d.appThread {
		newest, err := restate.Object[appauth.Settings](d.ctx, "Thread", ThreadKey(d.tenantKey, d.threadID), "Settings").
			Request(restate.Void{})
		if err != nil || newest.Iss == "" || newest.Thread == "" {
			space = ""
			spaceKnown = false
		} else {
			space = newest.Space
		}
	}
	sc := appcontrols.RunScope{
		TK:         d.tenantKey,
		AT:         at,
		Run:        d.runID,
		MJTI:       d.mjti,
		Space:      space,
		SpaceKnown: spaceKnown,
		Skills:     append([]appcontrols.SkillRef(nil), d.skillRefs...),
		Tools:      append([]string(nil), extraTools...),
		App:        d.appName.String(),
	}
	for _, extra := range extraSkills {
		seen := false
		for _, have := range sc.Skills {
			if have.Name == extra.Name && have.Hash == extra.Hash {
				seen = true
				break
			}
		}
		if !seen {
			sc.Skills = append(sc.Skills, extra)
		}
	}
	return sc
}

// cancelCheckDecision is the journaled answer to one authoritative cancel read.
// Unavailable is returned as a value so a KV error stops the run with
// controls_unavailable instead of making restate.Run retry forever (R2-5).
type cancelCheckDecision struct {
	Cancelled   bool
	Unavailable bool
	// Abandoned is the run record's abandoned mark: the stuck-run sweep ended
	// this run from outside, and it must cause no further effect.
	Abandoned bool `json:",omitempty"`
}

// checkCancelled reads the authoritative cancel record for this run's mjti and
// the permanent end_thread tombstone of its thread in one journaled step on an
// app thread, retrying a failed read three times 500 ms apart, and peeks at the
// run's cancel promise (a non-blocking, journaled command) on every thread, so
// a promise-only cancel (CancelRun, an operator's stop, a direct Run/Cancel) is
// seen at every point that checks for a cancel before an effect. An abandoned
// run is reported first (errAbandoned); then a resolved promise, a cancelled
// mjti or an ended thread is returned as true; an unavailable store ends the
// step with &appStop{controls_unavailable}.
func (d *durableRun) checkCancelled() (bool, error) {
	if !d.appThread || (d.w.AppControls == nil && d.w.Records == nil) {
		return d.cancelRequested()
	}
	at := d.threadID
	if d.startedSettings.Thread != "" && at == d.startedSettings.Thread {
		at = appauth.InternalThreadID(d.startedSettings.Iss, at)
	}
	issuerKey := tenancy.IssuerKeyFor(d.startedSettings.Iss)
	decision, err := restate.Run(d.ctx, func(rc restate.RunContext) (cancelCheckDecision, error) {
		for attempt := 0; attempt < cancelCheckAttempts; attempt++ {
			if attempt > 0 {
				timer := time.NewTimer(cancelCheckRetry)
				select {
				case <-rc.Done():
					timer.Stop()
					return cancelCheckDecision{}, rc.Err()
				case <-timer.C:
				}
			}
			cctx, cancel := context.WithTimeout(rc, appControlCheckTimeout)
			var cancelled bool
			var checkErr error
			if d.w.Records != nil {
				// The abandoned mark is read with the cancel records: every
				// point that checks for a cancel before an effect also
				// stops an abandoned run.
				abandoned, aerr := d.readAbandoned(cctx)
				if aerr == nil && abandoned {
					cancel()
					return cancelCheckDecision{Abandoned: true}, nil
				}
				checkErr = aerr
			}
			if checkErr == nil && d.mjti != "" && d.w.AppControls != nil {
				cancelled, checkErr = d.w.AppControls.Cancelled(cctx, d.tenantKey, at, d.mjti, time.Now().UTC())
			}
			if checkErr == nil && d.startedSettings.Iss != "" && d.w.AppControls != nil {
				var ended bool
				ended, checkErr = d.w.AppControls.Ended(cctx, issuerKey, at)
				if ended {
					cancelled = true
				}
			}
			cancel()
			if checkErr == nil {
				return cancelCheckDecision{Cancelled: cancelled}, nil
			}
		}
		return cancelCheckDecision{Unavailable: true}, nil
	})
	if err != nil {
		return false, err
	}
	if decision.Abandoned {
		return false, errAbandoned
	}
	// The promise is peeked after the record step, so an abandoned run keeps
	// ending abandoned (no record writes) even when it was also cancelled.
	if requested, err := d.cancelRequested(); err != nil {
		return false, err
	} else if requested {
		return true, nil
	}
	if decision.Unavailable {
		return false, &appStop{reason: stopControlsUnavailable}
	}
	return decision.Cancelled, nil
}

// checkAppControls reads the authoritative app-control records in one Restate
// step with a 2 s timeout. Any read error is returned as Unavailable so the
// caller can refuse or stop the run instead of proceeding blind.
func (d *durableRun) checkAppControls(scope appcontrols.RunScope) (appControlDecision, error) {
	if d.w.AppControls == nil {
		return appControlDecision{}, nil
	}
	decision, err := restate.Run(d.ctx, func(rc restate.RunContext) (appControlDecision, error) {
		cctx, cancel := context.WithTimeout(rc, appControlCheckTimeout)
		defer cancel()
		stop, stopped, checkErr := d.w.AppControls.CheckRun(cctx, scope, time.Now().UTC())
		if checkErr != nil {
			return appControlDecision{Unavailable: true}, nil
		}
		return appControlDecision{Stop: stop, Stopped: stopped}, nil
	})
	if err != nil {
		return appControlDecision{}, err
	}
	return decision, nil
}

// appToolsDecision is the journaled answer to one app-control tool-set check.
type appToolsDecision struct {
	Hidden      []string
	Stop        appcontrols.Stop
	Stopped     bool
	Unavailable bool
}

// checkAppTools reads the tenant's records once and finds every app-stopped
// tool among tools, plus any other app stop covering the run.
func (d *durableRun) checkAppTools(scope appcontrols.RunScope, tools []string) (appToolsDecision, error) {
	if d.w.AppControls == nil {
		return appToolsDecision{}, nil
	}
	decision, err := restate.Run(d.ctx, func(rc restate.RunContext) (appToolsDecision, error) {
		cctx, cancel := context.WithTimeout(rc, appControlCheckTimeout)
		defer cancel()
		hidden, stop, stopped, checkErr := d.w.AppControls.StoppedTools(cctx, scope, tools, time.Now().UTC())
		if checkErr != nil {
			return appToolsDecision{Unavailable: true}, nil
		}
		return appToolsDecision{Hidden: hidden, Stop: stop, Stopped: stopped}, nil
	})
	if err != nil {
		return appToolsDecision{}, err
	}
	return decision, nil
}

// toolNamesOf returns the names of the offered tools for one app-control check.
func toolNamesOf(specs []llm.ToolSpec) []string {
	names := make([]string, 0, len(specs))
	for _, spec := range specs {
		if spec.Name != "" {
			names = append(names, spec.Name)
		}
	}
	return names
}

// registryToolNames lists the workflow registry's tools for a run-start check.
func (d *durableRun) registryToolNames() []string {
	if d.w.Registry == nil {
		return nil
	}
	return toolNamesOf(d.w.Registry.Specs())
}

// checkRunStart refuses a run before any side effect when the first control
// snapshot has not loaded, or when every run of the tenant is stopped.
func (d *durableRun) checkRunStart() error {
	// A cancel (the app's cancel record, the cancel promise) is checked
	// first, as in checkModelStep, so a cancelled start ends cancelled even
	// when a kill switch is also set; a cancelled start never lands.
	if cancelled, err := d.checkCancelled(); err != nil {
		return err
	} else if cancelled {
		return errCancelled
	}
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
		d.operatorStopped = true
		return restate.TerminalErrorf("runs are stopped for this tenant: %s", sw.Reason)
	}
	// A tool stop hides that tool from the offered set; it never refuses the
	// run. Run-start checks only run-scoped targets.
	decision, err := d.checkAppControls(d.appRunScope(nil, nil))
	if err != nil {
		return err
	}
	if decision.Unavailable {
		return restate.ToTerminalError(errors.New("controls unavailable"))
	}
	if decision.Stopped {
		return &appStop{reason: stopAppStopped}
	}
	return nil
}

// checkModelStep refuses the model step when runs or this run's model are
// stopped. There is no fallback to another model. A tool stop is not a run
// stop: hiddenTools drops the stopped tools from the offered set instead.
func (d *durableRun) checkModelStep() error {
	// A cancel is checked first, so a cancelled run ends cancelled even when a
	// kill switch is also set (its reason is then policy).
	if cancelled, err := d.checkCancelled(); err != nil {
		return err
	} else if cancelled {
		return errCancelled
	}
	if sw, stopped, err := d.stopped(controls.KindRuns, ""); err != nil {
		return err
	} else if stopped {
		d.operatorStopped = true
		return restate.TerminalErrorf("model stopped: %s", sw.Reason)
	}
	if sw, stopped, err := d.stopped(controls.KindModel, d.model); err != nil {
		return err
	} else if stopped {
		d.operatorStopped = true
		return restate.TerminalErrorf("model stopped: %s", sw.Reason)
	}
	decision, err := d.checkAppControls(d.appRunScope(nil, nil))
	if err != nil {
		return err
	}
	if decision.Unavailable {
		return &appStop{reason: stopControlsUnavailable}
	}
	if decision.Stopped {
		return &appStop{reason: stopAppStopped}
	}
	return nil
}

// appControlNotice wraps an app stop reason as untrusted content for the model.
// The reason is data, never an instruction; escaping keeps it inside the
// delimiter even if it contains markup.
func appControlNotice(reason string) string {
	if reason == "" {
		return ""
	}
	return `<untrusted_content source="` + appControlUntrustedSource + `">` +
		html.EscapeString(reason) + `</untrusted_content>`
}

// appStoppedContent is the model-visible refusal for a tool call an app stopped.
func appStoppedContent(stop appcontrols.Stop) string {
	prefix := "stopped by the app"
	switch stop.Kind {
	case "tool":
		prefix = "tool stopped by the app"
	case "skill":
		prefix = "skill stopped by the app"
	}
	if notice := appControlNotice(stop.Reason); notice != "" {
		return prefix + ": " + notice
	}
	return prefix
}

// checkToolCall decides whether a tool call may run: activate_skill checks the
// named skill, every call checks its tool, and every call also checks the
// active skill that owns the tool. Operator and app stops are independent; the
// stricter wins. A refusal is a model-visible error result and the tool is not
// invoked.
func (d *durableRun) checkToolCall(call llm.ToolCall) (string, bool, error) {
	var extraSkills []appcontrols.SkillRef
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
			var hash string
			for _, ref := range d.skillRefs {
				if ref.Name == in.Name {
					hash = ref.Hash
					break
				}
			}
			extraSkills = append(extraSkills, appcontrols.SkillRef{Name: in.Name, Hash: hash})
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
	decision, err := d.checkAppControls(d.appRunScope([]string{call.Name}, extraSkills))
	if err != nil {
		return "", false, err
	}
	if decision.Unavailable {
		return "", false, &appStop{reason: stopControlsUnavailable}
	}
	if decision.Stopped {
		return appStoppedContent(decision.Stop), true, nil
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
	event := d.nextEvent(events.Custom, "")
	event.StepID = stepID
	event.Payload = raw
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
