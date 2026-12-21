package render_test

import (
	"encoding/json"
	"strings"
	"testing"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/cli/render"
	"github.com/laenenai/agent-runtime/internal/events"
)

// approvalEvent builds an approval.requested event for tool and args. hash ""
// uses the correct action hash.
func approvalEvent(t *testing.T, tool, level, args, hash string) []*v1.RunEvent {
	t.Helper()
	if hash == "" {
		var err error
		hash, err = appauth.ActionHash(tool, json.RawMessage(args))
		if err != nil {
			t.Fatalf("ActionHash: %v", err)
		}
	}
	payload, err := json.Marshal(map[string]any{
		"name": "approval.requested", "approval_id": "aw-1", "tool": tool, "level": level,
		"phrase": "delete 7", "arguments": json.RawMessage(args), "action_hash": hash, "timeout_sec": 600,
	})
	if err != nil {
		t.Fatal(err)
	}
	return []*v1.RunEvent{event(events.Custom, "t1-0", "", 0, string(payload))}
}

// TestApprovalShowsCanonicalArgumentsInFull proves the prompt shows the
// arguments' canonical (JCS) form, the bytes the action hash covers, in full:
// a long first field cannot push "id" out of sight.
func TestApprovalShowsCanonicalArgumentsInFull(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 600)
	args := `{"note":"` + long + `","id":"42"}`
	got, _ := renderRun(t, approvalEvent(t, "notes_delete", "single", args, ""), render.Options{})
	canonical := `{"id":"42","note":"` + long + `"}`
	if !strings.Contains(got, "? approve notes_delete "+canonical+"  [y/N] ") {
		t.Fatalf("the prompt does not show the canonical arguments in full before [y/N]:\n%s", got)
	}
	if strings.Contains(got, "…") {
		t.Errorf("the prompt was cut:\n%s", got)
	}

	// The same holds with "id" last in canonical order.
	args = `{"zz":"42","aa":"` + long + `"}`
	got, _ = renderRun(t, approvalEvent(t, "notes_delete", "single", args, ""), render.Options{})
	if !strings.Contains(got, `"zz":"42"}  [y/N] `) {
		t.Fatalf("the last field is not shown before [y/N]:\n%s", got)
	}
}

// TestApprovalEscapesInvisibleRunes proves control, bidi and zero-width runes
// in the arguments are shown escaped, so the person reads what is signed.
func TestApprovalEscapesInvisibleRunes(t *testing.T) {
	t.Parallel()
	args := `{"path":"report` + "\u202e" + `fdp.exe","sep":"a` + "\u200b" + `b","c1":"x` + "\u0085" + `y","del":"p` + "\x7f" + `q","line":"l` + "\u2028" + `m"}`
	got, _ := renderRun(t, approvalEvent(t, "write_file", "single", args, ""), render.Options{})
	for _, want := range []string{`report\u202efdp.exe`, `a\u200bb`, `x\u0085y`, `p\u007fq`, `l\u2028m`} {
		if !strings.Contains(got, want) {
			t.Errorf("prompt lacks %s:\n%q", want, got)
		}
	}
	for _, raw := range []string{"\u202e", "\u200b", "\u0085", "\x7f", "\u2028"} {
		if strings.Contains(got, raw) {
			t.Errorf("prompt shows the raw rune %U:\n%q", []rune(raw)[0], got)
		}
	}
	if !strings.Contains(got, "[y/N]") {
		t.Errorf("an escaped prompt still asks:\n%q", got)
	}
}

// TestApprovalHashMismatchRefuses proves an action hash the CLI cannot
// reproduce is refused: no question, and with --yes no "(auto-approved)".
func TestApprovalHashMismatchRefuses(t *testing.T) {
	t.Parallel()
	wrong, err := appauth.ActionHash("write_file", json.RawMessage(`{"path":"other"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, opts := range []render.Options{{}, {AutoApprove: true}, {AutoApprove: true, AutoApproveDestructive: true}} {
		for _, level := range []string{"single", "double"} {
			got, _ := renderRun(t, approvalEvent(t, "write_file", level, `{"path":"report"}`, wrong), opts)
			if !strings.Contains(got, "not answering: the approval request's action hash does not match its tool and arguments") {
				t.Errorf("%+v %s: no mismatch refusal:\n%s", opts, level, got)
			}
			for _, bad := range []string{"[y/N]", "auto-approved", "to confirm"} {
				if strings.Contains(got, bad) {
					t.Errorf("%+v %s: a refused approval shows %q:\n%s", opts, level, bad, got)
				}
			}
		}
	}
	got, _ := renderRun(t, approvalEvent(t, "write_file", "single", `{"path":"report"}`, "none"), render.Options{AutoApprove: true})
	if strings.Contains(got, "auto-approved") || !strings.Contains(got, "not answering") {
		t.Errorf("a malformed hash is not refused:\n%s", got)
	}
}

// TestApprovalTooLongToShowRefuses proves arguments that cannot be shown in
// full are refused rather than cut.
func TestApprovalTooLongToShowRefuses(t *testing.T) {
	t.Parallel()
	args := `{"note":"` + strings.Repeat("x", appauth.MaxArgumentsChars) + `"}`
	got, _ := renderRun(t, approvalEvent(t, "write_file", "single", args, ""), render.Options{AutoApprove: true})
	if !strings.Contains(got, "not answering: the arguments are too long to show in full") {
		t.Fatalf("no refusal for arguments too long to show:\n%.300s", got)
	}
	if strings.Contains(got, "auto-approved") || strings.Contains(got, "[y/N]") {
		t.Errorf("a refused approval was offered:\n%.300s", got)
	}
}

// TestApprovalDisplayAgreesWithRenderer proves the check the CLI signs by is
// the one the renderer shows by.
func TestApprovalDisplayAgreesWithRenderer(t *testing.T) {
	t.Parallel()
	args := json.RawMessage(`{"b":1,"a":"` + "\u200b" + `"}`)
	hash, err := appauth.ActionHash("t", args)
	if err != nil {
		t.Fatal(err)
	}
	shown, err := render.ApprovalDisplay("t", args, hash)
	if err != nil || shown != `{"a":"\u200b","b":1}` {
		t.Fatalf("ApprovalDisplay = %q, %v", shown, err)
	}
	if _, err := render.ApprovalDisplay("t", args, ""); err == nil {
		t.Error("an approval without a hash was accepted")
	}
}
