package labels_test

import (
	"testing"

	"github.com/laenenai/agent-runtime/internal/labels"
)

// TestMeetUnknownLevelFailsClosedToPublic pins Meet's direction: a ceiling is
// safe only downwards, so a level that cannot be read must meet to public, never
// to the permissive restricted.
func TestMeetUnknownLevelFailsClosedToPublic(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		left  labels.Label
		right labels.Label
	}{
		{
			name:  "unknown on the left",
			left:  labels.Label{Level: "secret", Compartments: []string{"a"}},
			right: mustParse(t, "confidential", []string{"a", "b"}),
		},
		{
			name:  "unknown on the right",
			left:  mustParse(t, "confidential", []string{"a", "b"}),
			right: labels.Label{Level: "secret", Compartments: []string{"b"}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := labels.Meet(tc.left, tc.right)
			if got.Level != "public" {
				t.Fatalf("met level: got %q, want public", got.Level)
			}
			if len(got.Compartments) != 0 {
				t.Fatalf("met compartments: got %v, want none", got.Compartments)
			}
		})
	}
}
