package agent

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// TestPhraseFromTargetArg proves a destructive tool that declares a target
// argument gets the operation and its value as the typed phrase.
func TestPhraseFromTargetArg(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		tool   string
		target string
		args   string
		want   string
	}{
		{
			name:   "last word is the verb",
			tool:   "mcp_notes_delete",
			target: "id",
			args:   `{"id":"vendor-7"}`,
			want:   "delete vendor-7",
		},
		{
			name:   "value is truncated to 64 characters",
			tool:   "mcp_accounts_remove",
			target: "vendor_id",
			args:   `{"vendor_id":"` + strings.Repeat("a", 70) + `"}`,
			want:   "remove " + strings.Repeat("a", 64),
		},
		{
			name:   "control characters cannot alter the prompt",
			tool:   "mcp_notes_delete",
			target: "id",
			args:   `{"id":"a\nb\tc"}`,
			want:   "delete a b c",
		},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := approvalPhrase(tt.tool, tt.target, json.RawMessage(tt.args))
			if err != nil {
				t.Fatalf("approvalPhrase: %v", err)
			}
			if got != tt.want {
				t.Errorf("approvalPhrase = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestPhraseRandomWithoutTarget proves a destructive tool with no declared
// target gets a short random phrase the model cannot predict.
func TestPhraseRandomWithoutTarget(t *testing.T) {
	t.Parallel()

	pattern := regexp.MustCompile(`^confirm [A-Z2-9]{4}$`)
	seen := make(map[string]bool)
	for i := 0; i < 32; i++ {
		got, err := approvalPhrase("mcp_notes_wipe", "", json.RawMessage(`{"all":true}`))
		if err != nil {
			t.Fatalf("approvalPhrase: %v", err)
		}
		if !pattern.MatchString(got) {
			t.Fatalf("approvalPhrase = %q, want %s", got, pattern)
		}
		seen[got] = true
	}
	if len(seen) < 2 {
		t.Errorf("approvalPhrase produced the same phrase %d times; the phrase is not random", 32)
	}
}

// TestPhraseNotFromModel proves a model-supplied confirm argument is neither
// the phrase nor accepted as the confirmation.
func TestPhraseNotFromModel(t *testing.T) {
	t.Parallel()

	args := json.RawMessage(`{"id":"7","confirm":"delete X"}`)
	phrase, err := approvalPhrase("mcp_notes_delete", "id", args)
	if err != nil {
		t.Fatalf("approvalPhrase: %v", err)
	}
	if phrase != "delete 7" {
		t.Fatalf("approvalPhrase = %q, want delete 7 (the target argument, not the model's text)", phrase)
	}
	approval := Approval{Level: tools.ApprovalDouble, Phrase: phrase}
	if err := approval.CheckConfirmation("delete X"); !errors.Is(err, ErrConfirmationMismatch) {
		t.Errorf("CheckConfirmation(model text) = %v, want ErrConfirmationMismatch", err)
	}
	if err := approval.CheckConfirmation("  DELETE 7 "); err != nil {
		t.Errorf("CheckConfirmation(trimmed, folded phrase) = %v, want nil", err)
	}
	if approval.Exhausted() {
		t.Error("a fresh approval reports its attempts exhausted")
	}
	approval.Mismatches = MaxConfirmationAttempts
	if !approval.Exhausted() {
		t.Error("an approval at the attempt limit does not report it exhausted")
	}
}

// TestPhraseFallsBackWhenTargetIsNotAString proves a declared target with a
// non-string value cannot produce a weak phrase such as an empty value: the
// random fallback is used instead.
func TestPhraseFallsBackWhenTargetIsNotAString(t *testing.T) {
	t.Parallel()

	pattern := regexp.MustCompile(`^confirm [A-Z2-9]{4}$`)
	for _, args := range []string{`{"id":7}`, `{"id":""}`, `{}`} {
		got, err := approvalPhrase("mcp_notes_delete", "id", json.RawMessage(args))
		if err != nil {
			t.Fatalf("approvalPhrase(%s): %v", args, err)
		}
		if !pattern.MatchString(got) {
			t.Errorf("approvalPhrase(%s) = %q, want the random fallback", args, got)
		}
	}
}

// TestPhraseFallsBackWhenTargetIsNotASCII proves a target value outside
// printable ASCII (an accent, a bidi override, a zero-width space) never
// reaches the phrase: the random fallback is used instead (change P-1).
func TestPhraseFallsBackWhenTargetIsNotASCII(t *testing.T) {
	t.Parallel()

	pattern := regexp.MustCompile(`^confirm [A-Z2-9]{4}$`)
	for _, value := range []string{"r\u00e9sum\u00e9.md", "a\u202eb", "a\u200bb"} {
		args := `{"id":"` + value + `"}`
		got, err := approvalPhrase("mcp_notes_delete", "id", json.RawMessage(args))
		if err != nil {
			t.Fatalf("approvalPhrase(%s): %v", args, err)
		}
		if !pattern.MatchString(got) {
			t.Errorf("approvalPhrase(%s) = %q, want the random fallback", args, got)
		}
	}
}

// TestApprovalConfigParsing proves the tenant overrides are validated before
// they can name a tool or an argument.
func TestApprovalConfigParsing(t *testing.T) {
	t.Parallel()

	names, err := ParseDestructiveTools(" mcp_notes_delete , write_note ,,")
	if err != nil {
		t.Fatalf("ParseDestructiveTools: %v", err)
	}
	if want := []string{"mcp_notes_delete", "write_note"}; len(names) != 2 || names[0] != want[0] || names[1] != want[1] {
		t.Errorf("ParseDestructiveTools = %v, want %v", names, want)
	}
	for _, bad := range []string{"mcp.notes.delete", "a b", "notes/delete"} {
		if _, err := ParseDestructiveTools(bad); err == nil {
			t.Errorf("ParseDestructiveTools(%q) = nil error, want a refusal", bad)
		}
	}

	args, err := ParseTargetArgs(" mcp_notes_delete:id , mcp_vendors_remove:vendor_id ")
	if err != nil {
		t.Fatalf("ParseTargetArgs: %v", err)
	}
	if args["mcp_notes_delete"] != "id" || args["mcp_vendors_remove"] != "vendor_id" {
		t.Errorf("ParseTargetArgs = %v, want both entries", args)
	}
	for _, bad := range []string{"mcp_notes_delete", ":id", "mcp_notes_delete:", "bad name:id", "mcp_notes_delete:two words"} {
		if _, err := ParseTargetArgs(bad); err == nil {
			t.Errorf("ParseTargetArgs(%q) = nil error, want a refusal", bad)
		}
	}
}

// policyTool is a minimal Tool whose approval policy a test can set.
type policyTool struct {
	approval bool
	level    tools.ApprovalLevel
	target   string
}

func (t *policyTool) Spec() llm.ToolSpec { return llm.ToolSpec{Name: "policy_tool"} }
func (t *policyTool) Kind() tools.Kind   { return tools.KindLocal }
func (t *policyTool) Approval() bool     { return t.approval }
func (t *policyTool) Level() tools.ApprovalLevel {
	return t.level
}
func (t *policyTool) TargetArg() string { return t.target }
func (t *policyTool) Invoke(context.Context, tools.Env, json.RawMessage) (tools.Result, error) {
	return tools.Result{}, nil
}

// TestApprovalPollBound proves the delivery-backstop poll interval starts at
// 60 s, doubles through 120, 240 and 480, and stays capped at 900 s.
func TestApprovalPollBound(t *testing.T) {
	t.Parallel()
	got := []int{
		int(approvalPollInitial / time.Second),
		int(nextApprovalPollDelay(approvalPollInitial) / time.Second),
	}
	for i := 0; i < 4; i++ {
		got = append(got, int(nextApprovalPollDelay(time.Duration(got[len(got)-1])*time.Second)/time.Second))
	}
	want := []int{60, 120, 240, 480, 900, 900}
	if len(got) != len(want) {
		t.Fatalf("poll delays = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("poll delays = %v, want %v", got, want)
		}
	}
}

// TestApprovalPolicyTenantOverrides proves DESTRUCTIVE_TOOLS and TARGET_ARGS
// override the tool's own metadata, including making a read-only tool
// destructive, and that a tool without an override keeps its level.
func TestApprovalPolicyTenantOverrides(t *testing.T) {
	t.Parallel()

	d := &durableRun{w: &RunWorkflow{
		DestructiveTools: []string{"write_note"},
		TargetArgs:       map[string]string{"write_note": "vendor_id"},
	}}
	level, target := d.approvalPolicy("write_note", &policyTool{level: tools.ApprovalNone})
	if level != tools.ApprovalDouble || target != "vendor_id" {
		t.Errorf("overridden policy = (%q, %q), want (double, vendor_id)", level, target)
	}

	level, target = d.approvalPolicy("read_note", &policyTool{level: tools.ApprovalSingle, target: "id"})
	if level != tools.ApprovalSingle || target != "id" {
		t.Errorf("tool policy = (%q, %q), want (single, id)", level, target)
	}
}
