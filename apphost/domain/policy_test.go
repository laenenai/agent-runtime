package domain_test

import (
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/domain"
)

func TestPolicyAdmits(t *testing.T) {
	policy, err := domain.ParsePolicy("internal", nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if policy.Admits(domain.RunState{Label: label(t, "public"), Model: domain.ModelLocal}) != true {
		t.Error("local model and covered public state must be admitted")
	}
	if policy.Admits(domain.RunState{Label: label(t, "public"), Model: domain.ModelPublic}) {
		t.Error("requires_local_model must refuse ModelPublic")
	}
	if policy.Admits(domain.RunState{Label: label(t, "restricted"), Model: domain.ModelLocal}) {
		t.Error("policy below the run classification must refuse")
	}
}

func TestParsePolicyRefuses(t *testing.T) {
	for _, tc := range []struct {
		name         string
		level        string
		compartments []string
		tools        []string
	}{
		{name: "33 tools", level: "public", tools: make([]string, 33)},
		{name: "duplicate tool", level: "public", tools: []string{"builtin/shell", "builtin/shell"}},
		{name: "provider tool", level: "public", tools: []string{"weather/forecast"}},
		{name: "bad level", level: "secret"},
		{name: "bad compartment", level: "public", compartments: []string{"A"}},
		{name: "too many compartments", level: "public", compartments: make([]string, 33)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := range tc.tools {
				if tc.tools[i] == "" {
					tc.tools[i] = "builtin/tool-" + strings.Repeat("x", i+1)
				}
			}
			for i := range tc.compartments {
				if tc.compartments[i] == "" {
					tc.compartments[i] = "c" + strings.Repeat("x", i)
				}
			}
			if _, err := domain.ParsePolicy(tc.level, tc.compartments, tc.tools, false); err == nil {
				t.Error("accepted invalid policy")
			}
		})
	}
}
