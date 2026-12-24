// Package devreset implements the destructive, development-only NATS reset.
// Deployments outside dev must not connect the reset administrator identities.
package devreset

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
)

// Run removes development work, authority and skill data. Each JetStream handle
// must belong to its named account's dev-reset administrator, not a service.
func Run(ctx context.Context, core, keys, skills jetstream.JetStream, out io.Writer) error {
	if core == nil || keys == nil || skills == nil {
		return errors.New("devreset: all three account handles are required")
	}
	if out == nil {
		out = io.Discard
	}
	if err := deleteObjects(ctx, core, "ws-", out); err != nil {
		return fmt.Errorf("devreset: CORE workspace object stores: %w", err)
	}
	if err := deleteObjects(ctx, core, "stage-", out); err != nil {
		return fmt.Errorf("devreset: CORE staging object stores: %w", err)
	}
	if err := deleteObjects(ctx, skills, "skills-", out); err != nil {
		return fmt.Errorf("devreset: SKILLS object stores: %w", err)
	}

	lister := keys.StreamNames(ctx)
	var names []string
	for name := range lister.Name() {
		if !natsx.ValidID(name) {
			return errors.New("devreset: invalid KEYS stream name")
		}
		names = append(names, name)
	}
	if err := lister.Err(); err != nil {
		return fmt.Errorf("devreset: list KEYS streams: %w", err)
	}
	for _, name := range names {
		_, _ = fmt.Fprintln(out, "dev-reset: deleting KEYS stream", name)
		if err := keys.DeleteStream(ctx, name); err != nil && !errors.Is(err, jetstream.ErrStreamNotFound) {
			return fmt.Errorf("devreset: delete KEYS stream: %w", err)
		}
	}

	_, _ = fmt.Fprintln(out, "dev-reset: deleting stream", natsx.StreamRunEvents)
	if err := core.DeleteStream(ctx, natsx.StreamRunEvents); err != nil && !errors.Is(err, jetstream.ErrStreamNotFound) {
		return fmt.Errorf("devreset: delete RUN_EVENTS: %w", err)
	}
	return nil
}

func deleteObjects(ctx context.Context, js jetstream.JetStream, prefix string, out io.Writer) error {
	stores := js.ObjectStoreNames(ctx)
	var names []string
	for name := range stores.Name() {
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		if !natsx.ValidID(name) {
			return errors.New("devreset: invalid object store name")
		}
		names = append(names, name)
	}
	if err := stores.Error(); err != nil {
		return fmt.Errorf("list object stores: %w", err)
	}
	for _, name := range names {
		_, _ = fmt.Fprintln(out, "dev-reset: deleting object store", name)
		if err := js.DeleteObjectStore(ctx, name); err != nil && !errors.Is(err, jetstream.ErrBucketNotFound) {
			return fmt.Errorf("delete object store: %w", err)
		}
	}
	return nil
}
