package delivery

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/laenenai/agent-runtime/apphost/domain"
	skillsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1"
	threadsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/threads/v1"
	appv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/v1"
)

var compartmentPattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

type validatedRef struct {
	name domain.QualifiedName
	hash domain.SkillHash
}

// ValidateRunState mirrors RunState and SensitivityLabel's buf.validate rules
// without using protovalidate. No violation echoes request content.
func ValidateRunState(input *threadsv1.RunState, field string) (domain.RunState, []*appv1.ValidationViolation) {
	if input == nil {
		return domain.RunState{}, []*appv1.ValidationViolation{violation(field, "required", "is required")}
	}
	var violations []*appv1.ValidationViolation
	if input.Label == nil {
		violations = append(violations, violation(field+".label", "required", "is required"))
	}
	_, levelErr := domain.ParseLevel(input.Label.GetLevel())
	if levelErr != nil {
		violations = append(violations, violation(field+".label.level", "string.in", "must be a supported sensitivity level"))
	}
	if len(input.Label.GetCompartments()) > 32 {
		violations = append(violations, violation(field+".label.compartments", "repeated.max_items", "must contain at most 32 compartments"))
	}
	seen := make(map[string]bool, len(input.Label.GetCompartments()))
	for i, compartment := range input.Label.GetCompartments() {
		itemField := fmt.Sprintf("%s.label.compartments[%d]", field, i)
		if len(compartment) > 64 {
			violations = append(violations, violation(itemField, "string.max_len", "must contain at most 64 characters"))
		}
		if !compartmentPattern.MatchString(compartment) {
			violations = append(violations, violation(itemField, "string.pattern", "must be a lowercase compartment name"))
		}
		if seen[compartment] {
			violations = append(violations, violation(itemField, "repeated.unique", "must not duplicate another compartment"))
		}
		seen[compartment] = true
	}
	model := domain.ModelClass(input.Model)
	switch input.Model {
	case threadsv1.ModelClass_MODEL_CLASS_LOCAL, threadsv1.ModelClass_MODEL_CLASS_PUBLIC:
	case threadsv1.ModelClass_MODEL_CLASS_UNSPECIFIED:
		violations = append(violations, violation(field+".model", "required", "is required"))
	default:
		violations = append(violations, violation(field+".model", "enum.defined_only", "must be a defined model class"))
	}
	if len(violations) != 0 {
		return domain.RunState{}, violations
	}
	label, err := domain.ParseLabel(input.Label.Level, input.Label.Compartments)
	if err != nil {
		return domain.RunState{}, []*appv1.ValidationViolation{violation(field+".label", "invalid", "is invalid")}
	}
	return domain.RunState{Label: label, Model: model}, nil
}

func validateRefs(refs []*skillsv1.SkillRef) ([]validatedRef, []*appv1.ValidationViolation) {
	var violations []*appv1.ValidationViolation
	if len(refs) < 1 {
		violations = append(violations, violation("skills", "repeated.min_items", "must contain at least one skill"))
	}
	if len(refs) > MaxStatusRefs {
		violations = append(violations, violation("skills", "repeated.max_items", "must contain at most 64 skills"))
	}
	validated := make([]validatedRef, 0, len(refs))
	seen := map[validatedRef]bool{}
	for i, ref := range refs {
		nameField := fmt.Sprintf("skills[%d].name", i)
		hashField := fmt.Sprintf("skills[%d].hash", i)
		if ref == nil {
			violations = append(violations, violation(fmt.Sprintf("skills[%d]", i), "required", "is required"))
			continue
		}
		name, nameErr := domain.ParseQualifiedName(ref.Name)
		if ref.Name == "" {
			violations = append(violations, violation(nameField, "required", "is required"))
		} else if nameErr != nil {
			violations = append(violations, violation(nameField, "string.pattern", "must be a valid qualified skill name"))
		}
		hash, hashErr := domain.ParseSkillHash(ref.Hash)
		if ref.Hash == "" {
			violations = append(violations, violation(hashField, "required", "is required"))
		} else if hashErr != nil {
			violations = append(violations, violation(hashField, "string.pattern", "must be a valid skill hash"))
		}
		if nameErr == nil && hashErr == nil {
			candidate := validatedRef{name: name, hash: hash}
			if !seen[candidate] {
				seen[candidate] = true
				validated = append(validated, candidate)
			}
		}
	}
	return validated, violations
}

func validateSearch(query string, pageSize int32, pageToken string) []*appv1.ValidationViolation {
	var violations []*appv1.ValidationViolation
	switch {
	case !utf8.ValidString(query):
		violations = append(violations, violation("query", "string.pattern", "must be valid UTF-8 text without control characters"))
	case utf8.RuneCountInString(query) < 1:
		violations = append(violations, violation("query", "string.min_len", "must contain at least one character"))
	case utf8.RuneCountInString(query) > MaxQueryCodePoints:
		violations = append(violations, violation("query", "string.max_len", "must contain at most 200 characters"))
	case strings.ContainsFunc(query, unicode.IsControl):
		violations = append(violations, violation("query", "string.pattern", "must not contain control characters"))
	}
	if pageSize < 0 {
		violations = append(violations, violation("page_size", "int32.gte", "must be zero or greater"))
	}
	if pageSize > MaxPageSize {
		violations = append(violations, violation("page_size", "int32.lte", "must contain a value of at most 50"))
	}
	if len(pageToken) > MaxPageTokenBytes {
		violations = append(violations, violation("page_token", "string.max_len", "must contain at most 512 bytes"))
	}
	return violations
}

func violation(field, rule, message string) *appv1.ValidationViolation {
	return &appv1.ValidationViolation{Field: field, Rule: rule, Message: message}
}
