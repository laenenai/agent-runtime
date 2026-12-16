package main

import (
	"testing"

	"github.com/laenenai/agent-runtime/internal/agent"
)

// TestMaxStepsCeilingConfig proves MAX_STEPS_CEILING defaults to 80 and a
// ceiling below the default step budget, or one that is not a number, is a
// startup error.
func TestMaxStepsCeilingConfig(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw     string
		want    int
		wantErr bool
	}{
		{raw: "", want: 80},
		{raw: "120", want: 120},
		{raw: "25", want: agent.DefaultMaxSteps},
		{raw: "24", wantErr: true},
		{raw: "0", wantErr: true},
		{raw: "-5", wantErr: true},
		{raw: "many", wantErr: true},
	}
	for _, tc := range cases {
		got, err := parseMaxStepsCeiling(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseMaxStepsCeiling(%q) = %d, want an error", tc.raw, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("parseMaxStepsCeiling(%q) = %d, %v; want %d", tc.raw, got, err, tc.want)
		}
	}
}
