package delivery_test

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/laenenai/agent-runtime/apphost/delivery"
	"github.com/laenenai/agent-runtime/apphost/domain"
	skillsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1"
	threadsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/threads/v1"
)

func TestRunStateValidation(t *testing.T) {
	f := newFixture(t)
	cases := map[string]func(*threadsv1.RunState){
		"missing label": func(state *threadsv1.RunState) {
			state.Label = nil
		},
		"secret level": func(state *threadsv1.RunState) {
			state.Label.Level = "secret"
		},
		"unspecified model": func(state *threadsv1.RunState) {
			state.Model = threadsv1.ModelClass_MODEL_CLASS_UNSPECIFIED
		},
		"unknown model": func(state *threadsv1.RunState) {
			state.Model = threadsv1.ModelClass(7)
		},
		"33 compartments": func(state *threadsv1.RunState) {
			state.Label.Compartments = make([]string, 33)
			for i := range state.Label.Compartments {
				state.Label.Compartments[i] = "c" + strings.Repeat("x", i%2)
			}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			state := validRunState()
			mutate(state)
			_, err := status(t, f, state, &skillsv1.SkillRef{Name: "org/a", Hash: string(skillHash("org/a", "v1"))})
			_ = requireConnectCode(t, err, connect.CodeInvalidArgument)
		})
	}

	_, err := status(t, f, nil, &skillsv1.SkillRef{Name: "org/a", Hash: string(skillHash("org/a", "v1"))})
	_ = requireConnectCode(t, err, connect.CodeInvalidArgument)

	for name, state := range map[string]*threadsv1.RunState{
		"duplicate compartment": {Label: &threadsv1.SensitivityLabel{Level: "public", Compartments: []string{"a", "a"}}, Model: threadsv1.ModelClass_MODEL_CLASS_LOCAL},
		"bad compartment":       {Label: &threadsv1.SensitivityLabel{Level: "public", Compartments: []string{"Bad"}}, Model: threadsv1.ModelClass_MODEL_CLASS_LOCAL},
		"long compartment":      {Label: &threadsv1.SensitivityLabel{Level: "public", Compartments: []string{strings.Repeat("a", 65)}}, Model: threadsv1.ModelClass_MODEL_CLASS_LOCAL},
	} {
		t.Run(name, func(t *testing.T) {
			_, err = f.service.GetSuggestedSkills(f.ctx, connect.NewRequest(&skillsv1.GetSuggestedSkillsRequest{RunState: state}))
			_ = requireConnectCode(t, err, connect.CodeInvalidArgument)
		})
	}
}

func TestValidateRunState(t *testing.T) {
	state, violations := delivery.ValidateRunState(validRunState(), "run_state")
	if len(violations) != 0 {
		t.Fatalf("violations = %v; want none", violations)
	}
	if state.Model != domain.ModelPublic || state.Label.Level != domain.LevelPublic {
		t.Fatalf("validated state = %v", state)
	}
}
