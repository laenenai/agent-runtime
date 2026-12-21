package agent

import (
	"context"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// RunGateServiceName is the public gate in front of the Run workflow's
// handlers that callers outside Restate need: Cancel (the gateway's CancelRun
// and the runtime's in-flight stopper) and Abandon (the runtime's stuck-run
// sweep). Run/Cancel and Run/Abandon are ingress-private (R3 Task 16g).
const RunGateServiceName = "RunGate"

// The audiences of a caller token for the gate's handlers.
var (
	RunGateCancelAudience  = callerauth.Audience(RunGateServiceName, "Cancel")
	RunGateAbandonAudience = callerauth.Audience(RunGateServiceName, "Abandon")
)

// GateRunInput names the Run workflow a gate call targets. The caller
// token's key claim is RunID, the workflow key.
type GateRunInput struct {
	RunID string `json:"run_id"`
}

// CallerKey is the target Run workflow (restatex.CallerKeyed).
func (in GateRunInput) CallerKey() string { return in.RunID }

// GateRunCancelInput names the run a RunGate/Cancel targets and the tenant key
// its caller holds the run under (Kin, R3 Task 16g). The caller token binds
// both: its key claim is RunID, and its body hash (bh) covers the whole body,
// TenantKey included, so a token for (tenant A, run) cannot be replayed for
// (tenant B, run). The gate forwards the tenant key to Run/Cancel, which
// refuses a run that belongs to another tenant.
type GateRunCancelInput struct {
	TenantKey tenancy.Key `json:"tenant_key"`
	RunID     string      `json:"run_id"`
}

// CallerKey is the target Run workflow (restatex.CallerKeyed).
func (in GateRunCancelInput) CallerKey() string { return in.RunID }

// RunCancelInput is Run/Cancel's input: the tenant key the caller holds the
// run under. Run/Cancel refuses a key that is not the run's own.
type RunCancelInput struct {
	TenantKey tenancy.Key `json:"tenant_key"`
}

// RunGate is the public, unkeyed RunGate service. It verifies the signed
// caller at admission (it never waits on anything, so a genuine token is
// checked within its 60 s life) and forwards to the ingress-private Run
// handler. Callers inside Restate (AppControl) call Run/Cancel directly.
type RunGate struct {
	// Callers verifies the signed caller. Nil refuses every call (fail
	// closed).
	Callers *callerauth.Verifier
}

// ServiceName pins the registered service name.
func (g *RunGate) ServiceName() string { return RunGateServiceName }

// Cancel requires a caller listed for RunGate/Cancel (apigw, or the
// runtime's in-flight stopper) whose token names in.RunID and covers
// in.TenantKey, validates both, then forwards the tenant key to the private
// Run/Cancel.
func (g *RunGate) Cancel(ctx restate.Context, in GateRunCancelInput) error {
	if err := callerauth.Require(ctx, g.Callers, RunGateCancelAudience, in.RunID); err != nil {
		return err
	}
	if !natsx.ValidID(in.RunID) {
		return restate.TerminalErrorf("run id: %v", natsx.ErrInvalidID)
	}
	if in.TenantKey.IsZero() || !natsx.ValidID(in.TenantKey.String()) {
		return restate.TerminalErrorf("tenant key: %v", natsx.ErrInvalidID)
	}
	_, err := restate.Workflow[restate.Void](ctx, "Run", in.RunID, "Cancel").Request(RunCancelInput{TenantKey: in.TenantKey})
	return err
}

// Abandon requires a caller listed for RunGate/Abandon (the runtime's
// stuck-run sweep) whose token names in.RunID, then forwards to the private
// Run/Abandon, which still checks the run's eligibility inside its record CAS.
func (g *RunGate) Abandon(ctx restate.Context, in GateRunInput) (bool, error) {
	if err := callerauth.Require(ctx, g.Callers, RunGateAbandonAudience, in.RunID); err != nil {
		return false, err
	}
	if !natsx.ValidID(in.RunID) {
		return false, restate.TerminalErrorf("run id: %v", natsx.ErrInvalidID)
	}
	return restate.Workflow[bool](ctx, "Run", in.RunID, "Abandon").Request(restate.Void{})
}

// CallRunCancel asks RunGate/Cancel to cancel the run runID, which the caller
// holds under the tenant key tk.
func CallRunCancel(ctx context.Context, c GateCaller, tk tenancy.Key, runID string) error {
	return c.Call(ctx, RunGateServiceName, "", "Cancel", GateRunCancelInput{TenantKey: tk, RunID: runID}, nil)
}

// IdempotentGateCaller is a GateCaller that can also attach repeated calls to
// one invocation by an idempotency key.
type IdempotentGateCaller interface {
	CallIdempotent(ctx context.Context, service, key, handler, idempotencyKey string, in, out any) error
}

// CallRunAbandon asks RunGate/Abandon to abandon the run runID, under
// idempotencyKey, and reports whether this call ended it. The key must be
// unguessable (the sweep's abandonIdempotencyKey): Restate keeps a refusal
// cached under it for its idempotency retention.
func CallRunAbandon(ctx context.Context, c IdempotentGateCaller, runID, idempotencyKey string, won *bool) error {
	return c.CallIdempotent(ctx, RunGateServiceName, "", "Abandon", idempotencyKey, GateRunInput{RunID: runID}, won)
}
