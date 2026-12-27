package domain_test

import (
	"testing"

	"github.com/laenenai/agent-runtime/apphost/domain"
)

func label(t *testing.T, level string, compartments ...string) domain.Label {
	t.Helper()
	result, err := domain.ParseLabel(level, compartments)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestLabelCovers(t *testing.T) {
	if !label(t, "confidential", "a", "b").Covers(label(t, "internal", "a")) {
		t.Error("confidential{a,b} must cover internal{a}")
	}
	if label(t, "restricted").Covers(label(t, "public", "x")) {
		t.Error("restricted{} must not cover public{x}")
	}
	parsed := label(t, "internal", "b", "a")
	if len(parsed.Compartments) != 2 || parsed.Compartments[0] != "a" || parsed.Compartments[1] != "b" {
		t.Errorf("compartments are not sorted: %v", parsed.Compartments)
	}
	for _, tc := range []struct {
		level string
		want  domain.Level
	}{
		{level: "public", want: domain.LevelPublic},
		{level: "internal", want: domain.LevelInternal},
		{level: "confidential", want: domain.LevelConfidential},
		{level: "restricted", want: domain.LevelRestricted},
	} {
		level, err := domain.ParseLevel(tc.level)
		if err != nil || level != tc.want {
			t.Errorf("ParseLevel(%q) = %v, %v; want %v", tc.level, level, err, tc.want)
		}
		if level.String() != tc.level {
			t.Errorf("String() = %q, want %q", level.String(), tc.level)
		}
	}
	if _, err := domain.ParseLevel("secret"); err == nil {
		t.Error("accepted unknown level")
	}
	if _, err := domain.ParseLabel("internal", []string{"A"}); err == nil {
		t.Error("accepted invalid compartment")
	}
	if _, err := domain.ParseLabel("internal", []string{"a", "a"}); err == nil {
		t.Error("accepted duplicate compartment")
	}
}
