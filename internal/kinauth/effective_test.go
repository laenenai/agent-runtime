package kinauth_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/kinauth"
	"github.com/laenenai/agent-runtime/internal/labels"
)

// runSettings returns a complete Settings value for the stricter-of tests. The
// tests never verify it; every member is set directly.
func runSettings() kinauth.Settings {
	return kinauth.Settings{
		Iss:     issuerID,
		Aud:     deploymentID,
		Thread:  "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Tenant:  "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Space:   "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Owner:   "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		IAT:     1_700_000_000,
		Version: 7,
		Ceiling: labels.Label{Level: "confidential", Compartments: []string{"hr"}},
		Limits: kinauth.Limits{
			ModelCalls:         20,
			Seconds:            600,
			MaxApprovalsPerRun: 5,
			MaxRunSeconds:      3600,
		},
		ApprovalWaitSeconds: 300,
		ApprovalHoldSeconds: 86400,
		Ctx:                 map[string]string{"project": "prj_01JFQ7Z8K3M9X2C4V6B8N0P1R3"},
		ModelPolicy: kinauth.ModelPolicy{
			AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
			AllowedModels:  []string{"claude-sonnet", "local/llama"},
		},
	}
}

func TestStricterCeiling(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		newest labels.Label
		want   labels.Label
	}{
		{
			name:   "lower_level_is_tighter",
			newest: labels.Label{Level: "internal"},
			want:   labels.Label{Level: "internal"},
		},
		{
			name:   "fewer_compartments_is_tighter",
			newest: labels.Label{Level: "confidential"},
			want:   labels.Label{Level: "confidential"},
		},
		{
			name:   "higher_level_is_a_loosening",
			newest: labels.Label{Level: "restricted"},
			want:   labels.Label{Level: "confidential", Compartments: []string{"hr"}},
		},
		{
			name:   "other_compartment_is_not_covered",
			newest: labels.Label{Level: "confidential", Compartments: []string{"legal"}},
			want:   labels.Label{Level: "confidential", Compartments: []string{"hr"}},
		},
	}

	started := runSettings()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			newest := started
			newest.Ceiling = tc.newest
			got := kinauth.Stricter(started, newest)
			if !reflect.DeepEqual(got.Ceiling, tc.want) {
				t.Fatalf("ceiling = %#v, want %#v", got.Ceiling, tc.want)
			}
		})
	}
}

func TestStricterLimits(t *testing.T) {
	t.Parallel()
	started := runSettings()
	newest := started
	newest.Limits = kinauth.Limits{
		ModelCalls:         10,   // smaller than started's 20
		Seconds:            900,  // larger than started's 600
		MaxApprovalsPerRun: 3,    // smaller than started's 5
		MaxRunSeconds:      7200, // larger than started's 3600
	}
	newest.ApprovalWaitSeconds = 60   // smaller than started's 300
	newest.ApprovalHoldSeconds = 1200 // smaller than started's 86400

	got := kinauth.Stricter(started, newest)
	want := kinauth.Limits{
		ModelCalls:         10,
		Seconds:            600,
		MaxApprovalsPerRun: 3,
		MaxRunSeconds:      3600,
	}
	if got.Limits != want {
		t.Fatalf("limits = %#v, want %#v", got.Limits, want)
	}
	if got.ApprovalWaitSeconds != 60 || got.ApprovalHoldSeconds != 1200 {
		t.Fatalf("approval seconds = %d/%d, want 60/1200",
			got.ApprovalWaitSeconds, got.ApprovalHoldSeconds)
	}
}

func TestStricterModelPolicy(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		newest kinauth.ModelPolicy
		want   kinauth.ModelPolicy
	}{
		{
			name: "subset_of_classes_and_models_is_tighter",
			newest: kinauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL"},
				AllowedModels:  []string{"local/llama"},
			},
			want: kinauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL"},
				AllowedModels:  []string{"local/llama"},
			},
		},
		{
			name: "subset_of_models_is_tighter",
			newest: kinauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
				AllowedModels:  []string{"claude-sonnet"},
			},
			want: kinauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
				AllowedModels:  []string{"claude-sonnet"},
			},
		},
		{
			name: "empty_models_means_all_and_is_wider",
			newest: kinauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
			},
			want: kinauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
				AllowedModels:  []string{"claude-sonnet", "local/llama"},
			},
		},
		{
			name: "disjoint_models_keep_started",
			newest: kinauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
				AllowedModels:  []string{"other-model"},
			},
			want: kinauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
				AllowedModels:  []string{"claude-sonnet", "local/llama"},
			},
		},
		{
			name: "all_models_is_wider_than_a_list",
			newest: kinauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
			},
			want: kinauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
				AllowedModels:  []string{"claude-sonnet", "local/llama"},
			},
		},
	}

	started := runSettings()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			newest := started
			newest.ModelPolicy = tc.newest
			got := kinauth.Stricter(started, newest)
			if !reflect.DeepEqual(got.ModelPolicy, tc.want) {
				t.Fatalf("model_policy = %#v, want %#v", got.ModelPolicy, tc.want)
			}
		})
	}

	// A wider class set is not a subset, even when the models are unchanged.
	narrow := started
	narrow.ModelPolicy = kinauth.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_LOCAL"}}
	wider := narrow
	wider.ModelPolicy = kinauth.ModelPolicy{
		AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
	}
	if got := kinauth.Stricter(narrow, wider); !reflect.DeepEqual(got.ModelPolicy, narrow.ModelPolicy) {
		t.Fatalf("wider classes: model_policy = %#v, want the started %#v", got.ModelPolicy, narrow.ModelPolicy)
	}
}

func TestMaxRunEnd(t *testing.T) {
	t.Parallel()
	const iat = int64(1_700_000_000)
	cases := []struct {
		name           string
		startedSeconds uint32
		newestSeconds  uint32
		wantSeconds    uint32
	}{
		{name: "started_is_shorter", startedSeconds: 600, newestSeconds: 3600, wantSeconds: 600},
		{name: "newest_is_shorter", startedSeconds: 3600, newestSeconds: 600, wantSeconds: 600},
		{name: "equal", startedSeconds: 900, newestSeconds: 900, wantSeconds: 900},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			started := runSettings()
			started.Limits.MaxRunSeconds = tc.startedSeconds
			newest := started
			newest.Limits.MaxRunSeconds = tc.newestSeconds

			got := kinauth.MaxRunEnd(iat, started, newest)
			want := time.Unix(iat, 0).Add(time.Duration(tc.wantSeconds) * time.Second)
			if !got.Equal(want) {
				t.Fatalf("MaxRunEnd = %v, want %v", got, want)
			}
		})
	}
}

func TestHoldTighter(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		old  uint32
		next uint32
		want bool
	}{
		{name: "smaller_hold_is_tighter", old: 86400, next: 3600, want: true},
		{name: "larger_hold_is_a_loosening", old: 3600, next: 86400, want: false},
		{name: "equal_hold_is_not_tighter", old: 3600, next: 3600, want: false},
	}

	old := runSettings()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			hold := old
			hold.ApprovalHoldSeconds = tc.next
			base := old
			base.ApprovalHoldSeconds = tc.old
			if got := kinauth.Tightened(base, hold); got != tc.want {
				t.Fatalf("Tightened = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTightened(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(*kinauth.Settings)
		want   bool
	}{
		{name: "unchanged", mutate: func(*kinauth.Settings) {}, want: false},
		{name: "lower_ceiling", mutate: func(s *kinauth.Settings) {
			s.Ceiling = labels.Label{Level: "internal"}
		}, want: true},
		{name: "higher_ceiling", mutate: func(s *kinauth.Settings) {
			s.Ceiling = labels.Label{Level: "restricted"}
		}, want: false},
		{name: "fewer_model_calls", mutate: func(s *kinauth.Settings) { s.Limits.ModelCalls-- }, want: true},
		{name: "fewer_seconds", mutate: func(s *kinauth.Settings) { s.Limits.Seconds-- }, want: true},
		{name: "fewer_approvals", mutate: func(s *kinauth.Settings) { s.Limits.MaxApprovalsPerRun-- }, want: true},
		{name: "shorter_max_run", mutate: func(s *kinauth.Settings) { s.Limits.MaxRunSeconds-- }, want: true},
		{name: "shorter_wait", mutate: func(s *kinauth.Settings) { s.ApprovalWaitSeconds-- }, want: true},
		{name: "shorter_hold", mutate: func(s *kinauth.Settings) { s.ApprovalHoldSeconds-- }, want: true},
		{name: "tighter_model_policy", mutate: func(s *kinauth.Settings) {
			s.ModelPolicy.AllowedClasses = []string{"MODEL_CLASS_LOCAL"}
		}, want: true},
		{name: "disjoint_model_policy", mutate: func(s *kinauth.Settings) {
			s.ModelPolicy.AllowedModels = []string{"other-model"}
		}, want: false},
		{name: "wider_model_policy", mutate: func(s *kinauth.Settings) {
			s.ModelPolicy.AllowedModels = nil
		}, want: false},
	}

	old := runSettings()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			next := old
			tc.mutate(&next)
			if got := kinauth.Tightened(old, next); got != tc.want {
				t.Fatalf("Tightened = %v, want %v", got, tc.want)
			}
		})
	}
}
