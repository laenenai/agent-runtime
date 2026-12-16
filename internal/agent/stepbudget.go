package agent

import (
	"log/slog"
	"strconv"
	"strings"

	"github.com/laenenai/agent-runtime/internal/skills"
)

// DefaultMaxStepsCeiling caps the step budget a skill may raise a run to when
// the workflow sets no MaxStepsCeiling.
const DefaultMaxStepsCeiling = 80

// skillMaxStepsMetaKey is the skill metadata key that declares the steps a
// run needs once the skill is active.
const skillMaxStepsMetaKey = "x-runtime.max-steps"

// StepBudget is the run's step limit: the current one, or the higher budget
// an activated skill declared. The loop calls it after every step.
func (d *durableRun) StepBudget(current int) int {
	return max(current, d.maxSteps)
}

// raiseStepBudget applies an activated skill's x-runtime.max-steps: the run's
// limit becomes the larger of the two, never above the ceiling. It runs on the
// journaled activate_skill result, so a replay raises it at the same step. An
// invalid value is ignored with a warning naming the skill.
func (d *durableRun) raiseStepBudget(skill skills.Skill) {
	raw, ok := skill.Metadata[skillMaxStepsMetaKey]
	if !ok {
		return
	}
	declared, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || declared < 1 {
		slog.Warn("agent: ignoring invalid skill step budget", "skill", skill.Name, "key", skillMaxStepsMetaKey)
		return
	}
	d.maxSteps = max(d.maxSteps, min(declared, d.w.maxStepsCeiling()))
}

// maxStepsCeiling is the configured ceiling, or DefaultMaxStepsCeiling.
func (w *RunWorkflow) maxStepsCeiling() int {
	if w.MaxStepsCeiling > 0 {
		return w.MaxStepsCeiling
	}
	return DefaultMaxStepsCeiling
}
