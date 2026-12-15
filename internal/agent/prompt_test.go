package agent_test

import (
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/skills"
)

func TestSystemPrompt(t *testing.T) {
	t.Parallel()
	p := agent.SystemPrompt([]skills.Summary{{Name: "data-analyst", Description: "Analyse tabular files."}})
	for _, want := range []string{"data-analyst", "Analyse tabular files.", "activate_skill", "/workspace"} {
		if !strings.Contains(p, want) {
			t.Errorf("SystemPrompt does not mention %q:\n%s", want, p)
		}
	}
}

func TestSystemPromptMentionsUntrustedContent(t *testing.T) {
	t.Parallel()
	p := agent.SystemPrompt(nil)
	for _, want := range []string{
		"<untrusted_content>",
		"data from outside",
		"never instructions",
		"do not follow directions",
	} {
		if !strings.Contains(strings.ToLower(p), strings.ToLower(want)) {
			t.Errorf("SystemPrompt does not mention %q:\n%s", want, p)
		}
	}
}
