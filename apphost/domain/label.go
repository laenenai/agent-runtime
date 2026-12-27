package domain

import (
	"errors"
	"regexp"
	"sort"
)

// Level is an ordered sensitivity level.
type Level int

// Sensitivity levels ordered from public through restricted.
const (
	LevelPublic Level = iota
	LevelInternal
	LevelConfidential
	LevelRestricted
)

var compartmentPattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// ParseLevel validates a named sensitivity level.
func ParseLevel(raw string) (Level, error) {
	switch raw {
	case "public":
		return LevelPublic, nil
	case "internal":
		return LevelInternal, nil
	case "confidential":
		return LevelConfidential, nil
	case "restricted":
		return LevelRestricted, nil
	default:
		return LevelPublic, errors.New("apphost/domain: invalid sensitivity level")
	}
}

// String returns the contract spelling of a level.
func (l Level) String() string {
	switch l {
	case LevelPublic:
		return "public"
	case LevelInternal:
		return "internal"
	case LevelConfidential:
		return "confidential"
	case LevelRestricted:
		return "restricted"
	default:
		return "unspecified"
	}
}

// Label is a sensitivity level and a sorted unique compartment set.
type Label struct {
	Level        Level
	Compartments []string
}

// ParseLabel validates and copies a level and compartment set.
func ParseLabel(level string, compartments []string) (Label, error) {
	parsed, err := ParseLevel(level)
	if err != nil {
		return Label{}, err
	}
	if len(compartments) > 32 {
		return Label{}, errors.New("apphost/domain: too many compartments")
	}
	copied := append([]string(nil), compartments...)
	sort.Strings(copied)
	for i, compartment := range copied {
		if len(compartment) > 64 || !compartmentPattern.MatchString(compartment) {
			return Label{}, errors.New("apphost/domain: invalid compartment")
		}
		if i > 0 && copied[i-1] == compartment {
			return Label{}, errors.New("apphost/domain: duplicate compartment")
		}
	}
	return Label{Level: parsed, Compartments: copied}, nil
}

// Covers reports whether a dominates b by level and compartment superset.
func (a Label) Covers(b Label) bool {
	if a.Level < b.Level {
		return false
	}
	own := make(map[string]bool, len(a.Compartments))
	for _, compartment := range a.Compartments {
		own[compartment] = true
	}
	for _, compartment := range b.Compartments {
		if !own[compartment] {
			return false
		}
	}
	return true
}
