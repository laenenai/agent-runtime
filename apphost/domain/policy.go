package domain

import (
	"errors"
	"regexp"
)

// ModelClass is a contract model class value.
type ModelClass int

// Contract model class values.
const (
	ModelLocal  ModelClass = 1
	ModelPublic ModelClass = 2
)

// RunState is the caller state relevant to policy and stop decisions.
type RunState struct {
	Label Label
	Model ModelClass
}

// Policy is the policy stored only at approval time.
type Policy struct {
	MaxClassification  Label
	Tools              []string
	RequiresLocalModel bool
}

var toolPattern = regexp.MustCompile(`^(builtin|app|mcp/con_[0-9A-HJKMNP-TV-Z]{26})/[a-z0-9][a-z0-9._-]{0,62}$`)

// ParsePolicy validates an approval policy without copying content into errors.
func ParsePolicy(level string, compartments, tools []string, requiresLocal bool) (Policy, error) {
	label, err := ParseLabel(level, compartments)
	if err != nil {
		return Policy{}, err
	}
	if len(tools) > MaxTools {
		return Policy{}, errors.New("apphost/domain: too many policy tools")
	}
	copied := append([]string(nil), tools...)
	seen := make(map[string]bool, len(copied))
	for _, tool := range copied {
		if len(tool) > 128 || !toolPattern.MatchString(tool) {
			return Policy{}, errors.New("apphost/domain: invalid policy tool")
		}
		if seen[tool] {
			return Policy{}, errors.New("apphost/domain: duplicate policy tool")
		}
		seen[tool] = true
	}
	return Policy{MaxClassification: label, Tools: copied, RequiresLocalModel: requiresLocal}, nil
}

// Admits reports whether the policy admits a run state.
func (p Policy) Admits(rs RunState) bool {
	return p.MaxClassification.Covers(rs.Label) && (!p.RequiresLocalModel || rs.Model == ModelLocal)
}
