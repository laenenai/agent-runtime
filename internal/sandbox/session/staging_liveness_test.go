package session_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

func TestBackstopSweepIgnoresAnotherNodesHeartbeat(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	_, node, tenant := stagingSweepWorkspace(ctx, t, js)
	start := time.Now().Add(-time.Hour)
	if err := natsx.BeginStagingClaim(ctx, js, tenant, "session1", "th1", "claim1", start); err != nil {
		t.Fatal(err)
	}
	if err := natsx.BindStagingClaimNode(ctx, js, tenant, "th1", "claim1", "node-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := node.Put(ctx, tenant, "th1", "outputs/forged-liveness", strings.NewReader("payload")); err != nil {
		t.Fatal(err)
	}
	nodes, err := js.KeyValue(ctx, natsx.KVSandboxNodes)
	if err != nil {
		t.Fatal(err)
	}
	heartbeat := []byte(`{"node":"node-b","capacity":1,"active":1,"sandboxes":[{"id":"session1"}]}`)
	if _, err := nodes.Put(ctx, "node-b", heartbeat); err != nil {
		t.Fatal(err)
	}
	entry, err := nodes.Get(ctx, "node-b")
	if err != nil {
		t.Fatal(err)
	}

	// The owning node's last recorded heartbeat is stale. Only a forged claim
	// on node-b's fresh heartbeat could make this staging set look live.
	staging, err := js.KeyValue(ctx, natsx.KVWorkspaceStaging)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := staging.Keys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		if !strings.HasPrefix(key, "claim.") {
			continue
		}
		claim, err := staging.Get(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		var record map[string]any
		if err := json.Unmarshal(claim.Value(), &record); err != nil {
			t.Fatal(err)
		}
		record["heartbeat_at"] = entry.Created().Add(-time.Hour)
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := staging.Update(ctx, key, raw, claim.Revision()); err != nil {
			t.Fatal(err)
		}
	}

	sweeper := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, Now: func() time.Time { return entry.Created() },
	}
	if n, err := sweeper.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("another node's heartbeat kept staging live: deleted=%d err=%v, want 1, nil", n, err)
	}
}

func TestBackstopSweepBoundsLiveClaimLifetime(t *testing.T) {
	for _, observed := range []bool{true, false} {
		name := "never-observed"
		if observed {
			name = "fresh-heartbeat"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			_, js := testenv.NATS(t)
			_, node, tenant := stagingSweepWorkspace(ctx, t, js)
			now := time.Now()
			start := now.Add(-(8*time.Hour + 15*time.Minute))
			if err := natsx.BeginStagingClaim(ctx, js, tenant, "session1", "th1", "claim1", start); err != nil {
				t.Fatal(err)
			}
			if err := natsx.BindStagingClaimNode(ctx, js, tenant, "th1", "claim1", "node-a"); err != nil {
				t.Fatal(err)
			}
			if _, err := node.Put(ctx, tenant, "th1", "outputs/expired", strings.NewReader("payload")); err != nil {
				t.Fatal(err)
			}
			if observed {
				nodes, err := js.KeyValue(ctx, natsx.KVSandboxNodes)
				if err != nil {
					t.Fatal(err)
				}
				heartbeat := []byte(`{"node":"node-a","capacity":1,"active":1,"sandboxes":[{"id":"session1"}]}`)
				if _, err := nodes.Put(ctx, "node-a", heartbeat); err != nil {
					t.Fatal(err)
				}
			}
			sweeper := &session.BackstopSweeper{
				JS: js, Leader: func() bool { return true }, Now: func() time.Time { return now },
			}
			if n, err := sweeper.Sweep(ctx); err != nil || n != 1 {
				t.Fatalf("claim older than maximum session plus grace survived: deleted=%d err=%v, want 1, nil", n, err)
			}
		})
	}
}

func stagingClaimForTest(ctx context.Context, t *testing.T, js jetstream.JetStream, sessionID string) map[string]any {
	t.Helper()
	registry, err := js.KeyValue(ctx, natsx.KVWorkspaceStaging)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := registry.Keys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		if !strings.HasPrefix(key, "claim.") {
			continue
		}
		entry, err := registry.Get(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		var record map[string]any
		if err := json.Unmarshal(entry.Value(), &record); err != nil {
			t.Fatal(err)
		}
		if record["session_id"] == sessionID {
			return record
		}
	}
	t.Fatalf("no staging claim for %s", sessionID)
	return nil
}
