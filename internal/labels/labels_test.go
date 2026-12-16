package labels_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/labels"
)

func mustParse(t *testing.T, level string, comps []string) labels.Label {
	t.Helper()
	l, err := labels.Parse(level, comps)
	if err != nil {
		t.Fatalf("parse %q %v: %v", level, comps, err)
	}
	return l
}

func TestLabels(t *testing.T) {
	t.Parallel()

	internal := mustParse(t, "internal", nil)
	confidentialHR := mustParse(t, "confidential", []string{"hr"})
	if internal.Covers(confidentialHR) {
		t.Fatal("internal must not cover confidential{hr}")
	}
	if !confidentialHR.Covers(internal) {
		t.Fatal("a higher level must cover a lower one with fewer compartments")
	}
	if !confidentialHR.Covers(confidentialHR) {
		t.Fatal("a label must cover itself")
	}

	a := mustParse(t, "internal", []string{"a"})
	b := mustParse(t, "confidential", []string{"b"})
	joined := a.Join(b)
	if joined.Level != "confidential" {
		t.Fatalf("joined level: got %q, want confidential", joined.Level)
	}
	if want := []string{"a", "b"}; !slices.Equal(joined.Compartments, want) {
		t.Fatalf("joined compartments: got %v, want %v", joined.Compartments, want)
	}
	if !joined.Covers(a) || !joined.Covers(b) {
		t.Fatal("the join must cover both inputs")
	}

	if _, err := labels.Parse("secret", nil); err == nil {
		t.Fatal("an unknown level must be refused")
	}

	for _, bad := range []string{"HR", "a_b", "-a", "a-", "a--b", strings.Repeat("a", 65)} {
		if _, err := labels.Parse("internal", []string{bad}); err == nil {
			t.Fatalf("invalid compartment %q must be refused", bad)
		}
	}
	tooMany := make([]string, 33)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("c%d", i)
	}
	if _, err := labels.Parse("internal", tooMany); err == nil {
		t.Fatal("more than 32 compartments must be refused")
	}
}

func TestJoinUnknownLevelFailsClosed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		left  labels.Label
		right labels.Label
	}{
		{
			name:  "unknown on the left",
			left:  labels.Label{Level: "secret", Compartments: []string{"a"}},
			right: mustParse(t, "internal", []string{"b"}),
		},
		{
			name:  "unknown on the right",
			left:  mustParse(t, "internal", []string{"a"}),
			right: labels.Label{Level: "secret", Compartments: []string{"b"}},
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := tc.left.Join(tc.right)
			if got.Level != "restricted" {
				t.Fatalf("joined level: got %q, want restricted", got.Level)
			}
			if want := []string{"a", "b"}; !slices.Equal(got.Compartments, want) {
				t.Fatalf("joined compartments: got %v, want %v", got.Compartments, want)
			}
		})
	}
}
