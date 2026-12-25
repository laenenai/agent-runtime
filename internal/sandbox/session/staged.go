package session

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/nats-io/nats.go"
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

// confirmBackstopArchive tells the node that reported a backstop expiry that
// the archive its result carried is durably finalized, so it may destroy the
// sandbox's VM. It is published inside the same journaled run as the
// finalize: a crash between the two replays the run, the finalize replays as
// the no-op it already is, and the confirmation is retried — duplicate
// confirmations are level-triggered on the node, which is waiting for any
// confirmation naming its expiry's claim. The payload is that claim, so a
// stale confirmation cannot release a sandbox it does not belong to.
func confirmBackstopArchive(nc *nats.Conn, nodeID, sid string, r proto.Result) error {
	subj := proto.SubjArchived(nodeID, sid)
	if subj == "" || !natsx.ValidID(r.CommandID) {
		return fmt.Errorf("sandbox archive confirmation: %w", natsx.ErrInvalidID)
	}
	if nc == nil {
		return errors.New("sandbox archive confirmation: no NATS connection")
	}
	if err := nc.Publish(subj, []byte(r.CommandID)); err != nil {
		return fmt.Errorf("sandbox archive confirmation: %w", err)
	}
	if err := nc.Flush(); err != nil {
		return fmt.Errorf("sandbox archive confirmation: %w", err)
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
