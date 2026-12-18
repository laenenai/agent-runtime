package agent

import (
	"fmt"
	"strings"
)

// The model classes a App thread's policy names (README §2.3). The deployment's
// MODEL_CLASSES maps a model to one of these, and a model with no class is
// unknown: a App run refuses to call it rather than assuming it is safe.
const (
	ModelClassLocal  = "local"
	ModelClassPublic = "public"
)

// ParseModelClasses builds the deployment's model-class map from MODEL_CLASSES,
// a comma-separated list of model=class entries. MODELS names the models the
// deployment may call; this names which of them run locally and which are
// public. A malformed or repeated conflicting entry is a startup error, and an
// unknown class is refused so a typo cannot silently unclassify a model.
func ParseModelClasses(raw string) (map[string]string, error) {
	out := make(map[string]string)
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		model, class, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, fmt.Errorf("agent: MODEL_CLASSES: %q is not model=class", entry)
		}
		model, class = strings.TrimSpace(model), strings.TrimSpace(class)
		if model == "" || class == "" {
			return nil, fmt.Errorf("agent: MODEL_CLASSES: %q is not model=class", entry)
		}
		if class != ModelClassLocal && class != ModelClassPublic {
			return nil, fmt.Errorf("agent: MODEL_CLASSES: unknown class %q", class)
		}
		if previous, seen := out[model]; seen && previous != class {
			return nil, fmt.Errorf("agent: MODEL_CLASSES: %q is repeated with another class", model)
		}
		out[model] = class
	}
	return out, nil
}

// MaxModels is the largest allowlist ListModels can return, matching the
// contract response's max_items of 64.
const MaxModels = 64

// ValidateModelSettings refuses a startup model configuration the catalog
// contract cannot represent: every model in MODELS must have a class in
// MODEL_CLASSES, and the allowlist may hold at most MaxModels models.
func ValidateModelSettings(models []string, classes map[string]string) error {
	if len(models) > MaxModels {
		return fmt.Errorf("agent: MODELS: at most %d models are allowed, got %d", MaxModels, len(models))
	}
	for _, model := range models {
		class, ok := classes[model]
		if !ok || class == "" {
			return fmt.Errorf("agent: MODEL_CLASSES: model %q has no class", model)
		}
		if class != ModelClassLocal && class != ModelClassPublic {
			return fmt.Errorf("agent: MODEL_CLASSES: model %q has unknown class %q", model, class)
		}
	}
	return nil
}

// DefaultContextWindow is the model window assumed when the gateway did not
// report one. It is deliberately generous: a wrong smaller window would drop
// conversation the model could have read.
const DefaultContextWindow = 131072

// contextWindow is the input window for model, or DefaultContextWindow when
// the startup model list did not name it.
func (w *RunWorkflow) contextWindow(model string) int {
	if window := w.ModelWindows[model]; window > 0 {
		return window
	}
	return DefaultContextWindow
}

// defaultLabel is the run's label until the request carries one: the operator's
// DEFAULT_LABEL, or "internal" when that is unset.
func (w *RunWorkflow) defaultLabel() string {
	if w.DefaultLabel != "" {
		return w.DefaultLabel
	}
	return "internal"
}

// ParseModels builds a run's model allowlist from its two environment values.
// MODELS is the comma-separated list, in configuration order, and its first
// entry is the default; MODEL is accepted on its own and is the single entry
// when MODELS is unset. Blank entries are dropped and a repeated model keeps
// its first position, so a stray comma cannot put an empty model on the list.
//
// The runtime and the API gateway both call this, which is what keeps the
// allowlist the API enforces identical to the one the workflow enforces.
func ParseModels(models, model string) []string {
	var raw []string
	if strings.TrimSpace(models) != "" {
		raw = strings.Split(models, ",")
	} else if strings.TrimSpace(model) != "" {
		raw = []string{model}
	}

	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, m := range raw {
		m = strings.TrimSpace(m)
		if m == "" || seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, m)
	}
	return out
}
