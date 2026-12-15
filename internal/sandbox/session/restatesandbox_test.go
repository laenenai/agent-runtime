package session

import (
	"errors"
	"testing"

	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// A refusal a node reports for a model-caused failure must reach the tool layer
// as *tools.SandboxRefusal, because tools turns that into an error result and
// the run continues; any other error aborts or retries the step.
func TestExecOutcomeMapsRefusal(t *testing.T) {
	t.Parallel()
	res := proto.Result{Error: "path not allowed"}
	got, err := execOutcome(res)
	if got.Error != res.Error {
		t.Errorf("result error = %q, want %q", got.Error, res.Error)
	}
	var refusal *tools.SandboxRefusal
	if !errors.As(err, &refusal) {
		t.Fatalf("execOutcome error = %v (%T), want *tools.SandboxRefusal", err, err)
	}
	if refusal.Msg != "path not allowed" {
		t.Errorf("refusal message = %q, want %q", refusal.Msg, "path not allowed")
	}
}

// An exec that ran carries an Exit even when the node also set Error; its
// result is data for the model, not a refusal.
func TestExecOutcomeKeepsResultWithExit(t *testing.T) {
	t.Parallel()
	res := proto.Result{
		Exit:  &proto.ExitInfo{Code: 1},
		Error: "python interpreter restarted",
	}
	got, err := execOutcome(res)
	if err != nil {
		t.Fatalf("execOutcome error = %v, want nil when Exit is set", err)
	}
	if got.Exit == nil || got.Exit.Code != 1 {
		t.Errorf("result = %+v, want the exit status preserved", got)
	}
	if got.Error != res.Error {
		t.Errorf("result error = %q, want %q", got.Error, res.Error)
	}
}

func TestExecOutcomeNoError(t *testing.T) {
	t.Parallel()
	res := proto.Result{Exit: &proto.ExitInfo{Code: 0}, Stdout: "hi\n"}
	got, err := execOutcome(res)
	if err != nil {
		t.Fatalf("execOutcome error = %v, want nil", err)
	}
	if got.Stdout != "hi\n" {
		t.Errorf("stdout = %q, want %q", got.Stdout, "hi\n")
	}
}
