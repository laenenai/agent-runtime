package natsx_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

type tombstoneReleaseFaultJS struct {
	jetstream.JetStream
	failRelease bool
}

type tombstoneReleaseFaultKV struct {
	jetstream.KeyValue
	owner *tombstoneReleaseFaultJS
}

func (j *tombstoneReleaseFaultJS) KeyValue(ctx context.Context, bucket string) (jetstream.KeyValue, error) {
	kv, err := j.JetStream.KeyValue(ctx, bucket)
	if err != nil {
		return nil, err
	}
	return &tombstoneReleaseFaultKV{KeyValue: kv, owner: j}, nil
}

func (k *tombstoneReleaseFaultKV) Update(ctx context.Context, key string, value []byte, revision uint64) (uint64, error) {
	if k.owner.failRelease && strings.HasPrefix(key, "usage.") {
		k.owner.failRelease = false
		return 0, errors.New("injected staging release failure")
	}
	return k.KeyValue.Update(ctx, key, value, revision)
}

func TestDeleteRetriesStagingReleaseAfterTombstone(t *testing.T) {
	t.Setenv("STAGING_MAX_BYTES", "1048576")
	t.Setenv("STAGING_MAX_OBJECTS", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	faults := &tombstoneReleaseFaultJS{JetStream: js}
	core, node, tenant := retryWorkspaceJS(ctx, t, faults)
	first, err := node.Put(ctx, tenant, "th1", "outputs/first", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", first.Staged); err != nil {
		t.Fatal(err)
	}
	faults.failRelease = true
	if err := core.Delete(ctx, tenant, "th1", "outputs/first"); err == nil {
		t.Fatal("injected post-delete release failure was not returned")
	}
	if err := core.Delete(ctx, tenant, "th1", "outputs/first"); err != nil {
		t.Fatalf("tombstoned delete retry: %v", err)
	}

	second, err := node.Put(ctx, tenant, "th1", "outputs/second", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", second.Staged); err != nil {
		t.Fatalf("release retry left deleted object quota behind: %v", err)
	}
	readRetryPayload(ctx, t, core, tenant, "outputs/second")
}

func TestStagingOwnershipAndReleaseValidateIDs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	tenant := tenancy.KeyFor("https://issuer.test", "validation")
	if err := natsx.BindStagingClaimNode(ctx, js, tenant, "th1", "claim1", "bad.id"); !errors.Is(err, natsx.ErrInvalidID) {
		t.Fatalf("invalid claim node = %v, want ErrInvalidID", err)
	}
	if err := natsx.PrepareStagingRelease(ctx, js, "stage-"+tenant.String(), "unscoped", "bad.id"); !errors.Is(err, natsx.ErrInvalidID) {
		t.Fatalf("invalid pending release ID = %v, want ErrInvalidID", err)
	}
}
