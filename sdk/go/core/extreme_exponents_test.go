package core_test

import (
	"errors"
	"testing"

	"github.com/laenenai/agent-runtime/sdk/go/core"
)

// TestExtremeExponentsMatchReference pins the two extreme-exponent inputs to
// reference/jcs.py: its Decimal constructor rejects both as invalid_json.
func TestExtremeExponentsMatchReference(t *testing.T) {
	t.Parallel()

	for _, input := range []string{
		"1e99999999999999999999",
		"1.5e-9223372036854775808",
	} {
		got, err := core.Canonicalize([]byte(input))
		if !errors.Is(err, core.ErrInvalidJSON) {
			t.Fatalf("%s: got %q, err %v; want err %v", input, got, err, core.ErrInvalidJSON)
		}
		if len(got) != 0 {
			t.Fatalf("%s: got canonical %q alongside error", input, got)
		}
	}
}
