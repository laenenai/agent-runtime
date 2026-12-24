package natsx_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

func TestFinalizeStagedEnforcesSessionQuota(t *testing.T) {
	t.Run("object count", func(t *testing.T) {
		t.Setenv("STAGING_MAX_BYTES", "1048576")
		t.Setenv("STAGING_MAX_OBJECTS", "1")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, js := testenv.NATS(t)
		core, node, tenant := retryWorkspace(ctx, t, &stagingFaultJS{JetStream: js})
		first, err := node.Put(ctx, tenant, "th1", "outputs/one", strings.NewReader("one"))
		if err != nil {
			t.Fatal(err)
		}
		if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", first.Staged); err != nil {
			t.Fatal(err)
		}
		second, err := node.Put(ctx, tenant, "th1", "outputs/two", strings.NewReader("two"))
		if err != nil {
			t.Fatal(err)
		}
		if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", second.Staged); !errors.Is(err, natsx.ErrStagingQuota) {
			t.Fatalf("second staged object = %v, want ErrStagingQuota", err)
		}
	})

	t.Run("bytes", func(t *testing.T) {
		t.Setenv("STAGING_MAX_BYTES", "1")
		t.Setenv("STAGING_MAX_OBJECTS", "64")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, js := testenv.NATS(t)
		core, node, tenant := retryWorkspace(ctx, t, &stagingFaultJS{JetStream: js})
		staged, err := node.Put(ctx, tenant, "th1", "outputs/large", strings.NewReader("more than one byte"))
		if err != nil {
			t.Fatal(err)
		}
		if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", staged.Staged); !errors.Is(err, natsx.ErrStagingQuota) {
			t.Fatalf("oversized staged object = %v, want ErrStagingQuota", err)
		}
	})
}

func TestWorkspaceBucketHasConfiguredByteCeiling(t *testing.T) {
	t.Setenv("WORKSPACE_MAX_BYTES", "4096")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	core, _, tenant := retryWorkspace(ctx, t, &stagingFaultJS{JetStream: js})
	if core == nil {
		t.Fatal("missing core store")
	}
	stream, err := js.Stream(ctx, "OBJ_ws-"+tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.Config.MaxBytes != 4096 {
		t.Fatalf("workspace MaxBytes = %d, want 4096", info.Config.MaxBytes)
	}
}
