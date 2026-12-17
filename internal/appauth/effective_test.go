package appauth_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/labels"
)

// runSettings returns a complete Settings value for the stricter-of tests. The
// tests never verify it; every member is set directly.
func runSettings() appauth.Settings {
	return appauth.Settings{
		Iss:     issuerID,
		Aud:     deploymentID,
		Thread:  "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Tenant:  "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Space:   "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		Owner:   "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
		IAT:     1_700_000_000,
		Version: 7,
		Ceiling: labels.Label{Level: "confidential", Compartments: []string{"hr"}},
		Limits: appauth.Limits{
			ModelCalls:         20,
			Seconds:            600,
			MaxApprovalsPerRun: 5,
			MaxRunSeconds:      3600,
		},
		ApprovalWaitSeconds: 300,
		ApprovalHoldSeconds: 86400,
		Ctx:                 map[string]string{"project": "prj_01JFQ7Z8K3M9X2C4V6B8N0P1R3"},
		ModelPolicy: appauth.ModelPolicy{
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
			want:   labels.Label{Level: "internal", Compartments: []string{}},
		},
		{
			name:   "fewer_compartments_is_tighter",
			newest: labels.Label{Level: "confidential"},
			want:   labels.Label{Level: "confidential", Compartments: []string{}},
		},
		{
			name:   "higher_level_keeps_shared_compartments",
			newest: labels.Label{Level: "restricted"},
			want:   labels.Label{Level: "confidential", Compartments: []string{}},
		},
		{
			name:   "other_compartment_meets_to_no_compartments",
			newest: labels.Label{Level: "confidential", Compartments: []string{"legal"}},
			want:   labels.Label{Level: "confidential", Compartments: []string{}},
		},
	}

	started := runSettings()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			newest := started
			newest.Ceiling = tc.newest
			got := appauth.Stricter(started, newest)
			if !reflect.DeepEqual(got.Ceiling, tc.want) {
				t.Fatalf("ceiling = %#v, want %#v", got.Ceiling, tc.want)
			}
		})
	}
}

// TestStricterIncomparableCeiling covers labels where neither side covers the
// other: the effective ceiling must still take the tighter half of each, not
// keep the started label wholesale.
func TestStricterIncomparableCeiling(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		started labels.Label
		newest  labels.Label
		want    labels.Label
	}{
		{
			name:    "newest_drops_a_compartment_but_raises_the_level",
			started: labels.Label{Level: "confidential", Compartments: []string{"hr"}},
			newest:  labels.Label{Level: "restricted"},
			want:    labels.Label{Level: "confidential", Compartments: []string{}},
		},
		{
			name:    "each_side_has_a_compartment_the_other_lacks",
			started: labels.Label{Level: "confidential", Compartments: []string{"hr", "legal"}},
			newest:  labels.Label{Level: "internal", Compartments: []string{"legal", "finance"}},
			want:    labels.Label{Level: "internal", Compartments: []string{"legal"}},
		},
		{
			name:    "newest_lowers_the_level_but_adds_a_compartment",
			started: labels.Label{Level: "restricted", Compartments: []string{"hr"}},
			newest:  labels.Label{Level: "confidential", Compartments: []string{"hr", "legal"}},
			want:    labels.Label{Level: "confidential", Compartments: []string{"hr"}},
		},
	}

	base := runSettings()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			started := base
			started.Ceiling = tc.started
			newest := base
			newest.Ceiling = tc.newest
			got := appauth.Stricter(started, newest)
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
	newest.Limits = appauth.Limits{
		ModelCalls:         10,   // smaller than started's 20
		Seconds:            900,  // larger than started's 600
		MaxApprovalsPerRun: 3,    // smaller than started's 5
		MaxRunSeconds:      7200, // larger than started's 3600
	}
	newest.ApprovalWaitSeconds = 60   // smaller than started's 300
	newest.ApprovalHoldSeconds = 1200 // smaller than started's 86400

	got := appauth.Stricter(started, newest)
	want := appauth.Limits{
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
		newest appauth.ModelPolicy
		want   appauth.ModelPolicy
	}{
		{
			name: "subset_of_classes_and_models_is_tighter",
			newest: appauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL"},
				AllowedModels:  []string{"local/llama"},
			},
			want: appauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL"},
				AllowedModels:  []string{"local/llama"},
			},
		},
		{
			name: "subset_of_models_is_tighter",
			newest: appauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
				AllowedModels:  []string{"claude-sonnet"},
			},
			want: appauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
				AllowedModels:  []string{"claude-sonnet"},
			},
		},
		{
			name: "empty_models_means_all_and_is_wider",
			newest: appauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
			},
			want: appauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
				AllowedModels:  []string{"claude-sonnet", "local/llama"},
			},
		},
		{
			name: "disjoint_models_allow_nothing",
			newest: appauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
				AllowedModels:  []string{"other-model"},
			},
			want: appauth.ModelPolicy{},
		},
		{
			name: "all_models_is_wider_than_a_list",
			newest: appauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
			},
			want: appauth.ModelPolicy{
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
			got := appauth.Stricter(started, newest)
			if !reflect.DeepEqual(got.ModelPolicy, tc.want) {
				t.Fatalf("model_policy = %#v, want %#v", got.ModelPolicy, tc.want)
			}
		})
	}

	// A wider class set is not a subset, even when the models are unchanged.
	narrow := started
	narrow.ModelPolicy = appauth.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_LOCAL"}}
	wider := narrow
	wider.ModelPolicy = appauth.ModelPolicy{
		AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
	}
	if got := appauth.Stricter(narrow, wider); !reflect.DeepEqual(got.ModelPolicy, narrow.ModelPolicy) {
		t.Fatalf("wider classes: model_policy = %#v, want the started %#v", got.ModelPolicy, narrow.ModelPolicy)
	}
}

// TestStricterIncomparablePolicy covers policies where neither side is a
// subset of the other: the effective policy must be their intersection.
func TestStricterIncomparablePolicy(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		started appauth.ModelPolicy
		newest  appauth.ModelPolicy
		want    appauth.ModelPolicy
	}{
		{
			name: "classes_and_models_both_intersect",
			started: appauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
				AllowedModels:  []string{"claude-sonnet", "local/llama"},
			},
			newest: appauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_PUBLIC"},
				AllowedModels:  []string{"claude-sonnet", "other-model"},
			},
			want: appauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_PUBLIC"},
				AllowedModels:  []string{"claude-sonnet"},
			},
		},
		{
			name: "one_empty_model_list_keeps_the_other",
			started: appauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
				AllowedModels:  []string{"claude-sonnet", "local/llama"},
			},
			newest: appauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_PUBLIC"},
			},
			want: appauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_PUBLIC"},
				AllowedModels:  []string{"claude-sonnet", "local/llama"},
			},
		},
	}

	base := runSettings()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			started := base
			started.ModelPolicy = tc.started
			newest := base
			newest.ModelPolicy = tc.newest
			got := appauth.Stricter(started, newest)
			if !reflect.DeepEqual(got.ModelPolicy, tc.want) {
				t.Fatalf("model_policy = %#v, want %#v", got.ModelPolicy, tc.want)
			}
		})
	}
}

// TestStricterEmptyPolicyIntersectionAllowsNothing pins the fail-closed marker:
// when the intersection permits no class or no model, the effective policy has
// no allowed classes and the run must stop rather than fall back to "all".
func TestStricterEmptyPolicyIntersectionAllowsNothing(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		started appauth.ModelPolicy
		newest  appauth.ModelPolicy
	}{
		{
			name: "disjoint_classes",
			started: appauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL"},
				AllowedModels:  []string{"claude-sonnet"},
			},
			newest: appauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_PUBLIC"},
				AllowedModels:  []string{"claude-sonnet"},
			},
		},
		{
			name: "disjoint_models",
			started: appauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
				AllowedModels:  []string{"claude-sonnet"},
			},
			newest: appauth.ModelPolicy{
				AllowedClasses: []string{"MODEL_CLASS_LOCAL", "MODEL_CLASS_PUBLIC"},
				AllowedModels:  []string{"other-model"},
			},
		},
	}

	base := runSettings()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			started := base
			started.ModelPolicy = tc.started
			newest := base
			newest.ModelPolicy = tc.newest
			got := appauth.Stricter(started, newest)
			if !reflect.DeepEqual(got.ModelPolicy, appauth.ModelPolicy{}) {
				t.Fatalf("model_policy = %#v, want the empty allows-nothing policy", got.ModelPolicy)
			}
		})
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

			got := appauth.MaxRunEnd(iat, started, newest)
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
			if got := appauth.Tightened(base, hold); got != tc.want {
				t.Fatalf("Tightened = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTightened(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(*appauth.Settings)
		want   bool
	}{
		{name: "unchanged", mutate: func(*appauth.Settings) {}, want: false},
		{name: "lower_ceiling", mutate: func(s *appauth.Settings) {
			s.Ceiling = labels.Label{Level: "internal"}
		}, want: true},
		{name: "higher_ceiling_is_a_loosening", mutate: func(s *appauth.Settings) {
			s.Ceiling = labels.Label{Level: "restricted", Compartments: []string{"hr"}}
		}, want: false},
		{name: "incomparable_ceiling_drops_a_compartment", mutate: func(s *appauth.Settings) {
			s.Ceiling = labels.Label{Level: "restricted"}
		}, want: true},
		{name: "fewer_model_calls", mutate: func(s *appauth.Settings) { s.Limits.ModelCalls-- }, want: true},
		{name: "fewer_seconds", mutate: func(s *appauth.Settings) { s.Limits.Seconds-- }, want: true},
		{name: "fewer_approvals", mutate: func(s *appauth.Settings) { s.Limits.MaxApprovalsPerRun-- }, want: true},
		{name: "shorter_max_run", mutate: func(s *appauth.Settings) { s.Limits.MaxRunSeconds-- }, want: true},
		{name: "shorter_wait", mutate: func(s *appauth.Settings) { s.ApprovalWaitSeconds-- }, want: true},
		{name: "shorter_hold", mutate: func(s *appauth.Settings) { s.ApprovalHoldSeconds-- }, want: true},
		{name: "tighter_model_policy", mutate: func(s *appauth.Settings) {
			s.ModelPolicy.AllowedClasses = []string{"MODEL_CLASS_LOCAL"}
		}, want: true},
		{name: "disjoint_model_policy", mutate: func(s *appauth.Settings) {
			s.ModelPolicy.AllowedModels = []string{"other-model"}
		}, want: true},
		{name: "incomparable_model_policy_drops_a_choice", mutate: func(s *appauth.Settings) {
			s.ModelPolicy.AllowedClasses = []string{"MODEL_CLASS_LOCAL"}
			s.ModelPolicy.AllowedModels = []string{"claude-sonnet", "other-model"}
		}, want: true},
		{name: "wider_model_policy", mutate: func(s *appauth.Settings) {
			s.ModelPolicy.AllowedModels = nil
		}, want: false},
	}

	old := runSettings()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			next := old
			tc.mutate(&next)
			if got := appauth.Tightened(old, next); got != tc.want {
				t.Fatalf("Tightened = %v, want %v", got, tc.want)
			}
		})
	}
}
