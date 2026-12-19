package natsx_test

import (
	"context"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestRunEventsRetention8Days pins RUN_EVENTS retention at the contract's
// 604,800 s (max_run_seconds ceiling) + 86,400 s margin (§17), and proves an
// existing stream created with the old 24 h bound is updated in place by
// EnsureStreams, keeping its messages.
func TestRunEventsRetention8Days(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)

	// Recreate the stream as an earlier deployment had it: 24 h.
	if err := js.DeleteStream(ctx, natsx.StreamRunEvents); err != nil {
		t.Fatalf("delete stream: %v", err)
	}
	if _, err := js.CreateStream(ctx, jetstream.StreamConfig{
		Name:       natsx.StreamRunEvents,
		Subjects:   []string{"run.*.events"},
		MaxAge:     24 * time.Hour,
		Duplicates: 24 * time.Hour,
		Storage:    jetstream.FileStorage,
		Replicas:   1,
		Retention:  jetstream.LimitsPolicy,
	}); err != nil {
		t.Fatalf("create old stream: %v", err)
	}
	if _, err := js.Publish(ctx, "run.r1.events", []byte(`{}`)); err != nil {
		t.Fatalf("publish: %v", err)
	}

	if err := natsx.EnsureStreams(ctx, js, 1); err != nil {
		t.Fatalf("EnsureStreams: %v", err)
	}
	stream, err := js.Stream(ctx, natsx.StreamRunEvents)
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	if want := 691200 * time.Second; info.Config.MaxAge != want {
		t.Fatalf("MaxAge = %v, want %v (8 days)", info.Config.MaxAge, want)
	}
	if info.State.Msgs != 1 {
		t.Fatalf("messages after update = %d, want 1: the stream must be updated in place", info.State.Msgs)
	}
}
