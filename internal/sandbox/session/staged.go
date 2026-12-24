package session

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

var errStagedResult = errors.New("sandbox result has invalid staged output")

// finalizeResult authenticates and publishes the one output object a result
// may carry. Results without an output key must not smuggle a staging pointer.
func (o *Object) finalizeResult(ctx context.Context, a Assignment, r proto.Result) error {
	var outputs []string
	for _, name := range []string{r.FullOutputKey, r.ExportKey, r.ArchiveKey} {
		if name != "" {
			outputs = append(outputs, name)
		}
	}
	if len(outputs) == 0 && r.Staged == nil {
		return nil
	}
	if len(outputs) != 1 || r.Staged == nil || r.Staged.Name != outputs[0] {
		return stagedFailure(errStagedResult)
	}
	store, err := natsx.WorkspaceBucket(ctx, o.JS, a.TenantKey, o.Keys)
	if err != nil {
		return fmt.Errorf("sandbox result workspace: %w", err)
	}
	if err := store.FinalizeStaged(ctx, a.TenantKey, a.Thread, a.ClaimID, r.Staged); err != nil {
		return stagedFailure(fmt.Errorf("sandbox result finalize: %w", err))
	}
	return nil
}

// stagedFailure makes a forged or self-inconsistent result terminal inside a
// Restate Run step. Without this, Restate would correctly retry an ordinary
// side-effect error, but would retry hostile input forever. NATS/key-manager
// outages stay ordinary errors and remain retryable.
func stagedFailure(err error) error {
	for _, target := range []error{
		errStagedResult, natsx.ErrObjectDigest, natsx.ErrStagingQuota, natsx.ErrInvalidID,
		natsx.ErrInvalidObjectName, natsx.ErrTenantMismatch, natsx.ErrThreadMismatch,
		natsx.ErrWorkspaceKeyMismatch,
	} {
		if errors.Is(err, target) {
			return restate.ToTerminalError(err, restate.WithErrorCode(http.StatusUnprocessableEntity))
		}
	}
	return err
}
