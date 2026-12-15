package agent

import "strings"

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
