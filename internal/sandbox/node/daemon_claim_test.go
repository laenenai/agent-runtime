package node

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// countingManager delays Start past the shortened ack window and counts how
// many VMs it started.
type countingManager struct {
	inner  VMManager
	delay  time.Duration
	starts atomic.Int32
}

func (m *countingManager) Start(ctx context.Context, spec VMSpec) (VM, error) {
	m.starts.Add(1)
	if m.delay > 0 {
		timer := time.NewTimer(m.delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return m.inner.Start(ctx, spec)
}

// TestClaimSurvivesSlowStart proves a claim stays held while its VM boots and
// its files are staged. Booting routinely outlasts the consumer's ack window;
// without an in-progress ack the server redelivers the claim to another node,
// which starts a second VM for the same session.
//
// Two nodes share the durable consumer: the first holds the claim with a slow
// Start, and the second is idle and will take the claim the moment the server
// releases it.
func TestClaimSurvivesSlowStart(t *testing.T) {
	oldWait := ackWait
	ackWait = time.Second
	// Registered before the daemons so it runs after they have stopped
	// (cleanups are LIFO) and no goroutine is reading ackWait.
	t.Cleanup(func() { ackWait = oldWait })

	nc, js := testenv.NATS(t)
	// The core owns the durable consumer now; this test shortens its ack
	// window to observe a redelivery.
	ctxSetup, cancelSetup := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelSetup()
	if err := natsx.EnsureSandboxConsumer(ctxSetup, js, ackWait); err != nil {
		t.Fatalf("ensure sandbox consumer: %v", err)
	}
	slow := &countingManager{inner: NewLocalManager(t.TempDir()), delay: 3 * time.Second}
	idle := &countingManager{inner: NewLocalManager(t.TempDir())}

	ctx, cancel := context.WithCancel(context.Background())
	var daemons sync.WaitGroup
	runDaemon := func(nodeID string, vms VMManager) {
		daemons.Add(1)
		go func() {
			defer daemons.Done()
			if err := New(Config{NodeID: nodeID, Capacity: 1}, nc, js, vms).Run(ctx); err != nil && ctx.Err() == nil {
				t.Logf("sandboxd %s: %v", nodeID, err)
			}
		}()
	}
	t.Cleanup(func() {
		cancel()
		done := make(chan struct{})
		go func() { daemons.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("sandboxd did not stop")
		}
	})

	results := make(chan proto.Result, 8)
	for _, nodeID := range []string{"n1", "n2"} {
		sub, err := nc.Subscribe(proto.SubjResult(nodeID, "s1"), func(m *nats.Msg) {
			var r proto.Result
			if json.Unmarshal(m.Data, &r) == nil {
				results <- r
			}
		})
		if err != nil {
			t.Fatalf("subscribe %s: %v", nodeID, err)
		}
		t.Cleanup(func() { _ = sub.Unsubscribe() })
	}
	if err := nc.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}

	msg := proto.CreateMsg{
		SessionID:    "s1",
		TenantKey:    internalTenantKey,
		Thread:       "th1",
		V:            proto.ProtocolVersion,
		CommandID:    "aw1",
		WorkspaceKey: nodeThreadKey(t, js, internalTenantKey, "th1"),
	}
	b, err := proto.EncodeCreateMsg(msg)
	if err != nil {
		t.Fatalf("encode create: %v", err)
	}

	// The slow node takes the claim first; the idle node joins only once the
	// claim is in flight, because a redelivery is only observable if someone
	// else can take it.
	runDaemon("n1", slow)
	pctx, pcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer pcancel()
	if _, err := js.Publish(pctx, proto.SubjCreate, b, jetstream.WithMsgID(msg.SessionID)); err != nil {
		t.Fatalf("publish create: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool { return slow.starts.Load() == 1 })
	runDaemon("n2", idle)

	// The fixed node assigns when its Start returns. A redelivery would also
	// make the idle node assign the same session, which is the duplicate.
	assigned := 0
	deadline := time.After(6 * time.Second)
	for counting := true; counting; {
		select {
		case r := <-results:
			if r.Kind == proto.ResultAssigned {
				assigned++
			}
		case <-deadline:
			counting = false
		}
	}

	if assigned != 1 {
		t.Errorf("assigned results = %d, want 1", assigned)
	}
	if starts := slow.starts.Load() + idle.starts.Load(); starts != 1 {
		t.Errorf("VM starts = %d, want 1", starts)
	}
}

func waitFor(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition was not met in time")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
