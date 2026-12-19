package kvwalk_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/kvwalk"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestWalkFromTimeAndResume proves a walk starts at a time (so recent values
// are reached without reading older ones), stops at its limit, resumes after
// the sequence it stopped at, and skips deleted keys.
func TestWalkFromTimeAndResume(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	kv, err := js.CreateKeyValue(ctx, jetstream.KeyValueConfig{Bucket: "walk", History: 1})
	if err != nil {
		t.Fatalf("CreateKeyValue: %v", err)
	}
	for i := range 10 {
		if _, err := kv.Put(ctx, fmt.Sprintf("old%d", i), []byte("x")); err != nil {
			t.Fatalf("Put: %v", err)
		}
	}
	if err := kv.Delete(ctx, "old3"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	mid := time.Now()
	time.Sleep(20 * time.Millisecond)
	if _, err := kv.Put(ctx, "new", []byte("y")); err != nil {
		t.Fatalf("Put: %v", err)
	}

	var keys []string
	collect := func(key string, _ []byte, _ time.Time) { keys = append(keys, key) }
	p, err := kvwalk.Walk(ctx, js, "walk", kvwalk.From{Since: mid}, 0, collect)
	if err != nil || !p.Done || fmt.Sprint(keys) != "[new]" {
		t.Fatalf("walk from mid = %v, %+v, %v; want only new", keys, p, err)
	}

	keys = nil
	p, err = kvwalk.Walk(ctx, js, "walk", kvwalk.From{Since: mid.Add(-time.Hour)}, 4, collect)
	if err != nil || p.Done || p.Read != 4 || len(keys) != 4 {
		t.Fatalf("limited walk = %v, %+v, %v; want 4 read, not done", keys, p, err)
	}
	for !p.Done {
		if p, err = kvwalk.Walk(ctx, js, "walk", kvwalk.From{AfterSeq: p.LastSeq}, 4, collect); err != nil {
			t.Fatalf("resumed walk: %v", err)
		}
	}
	if fmt.Sprint(keys) != "[old0 old1 old2 old4 old5 old6 old7 old8 old9 new]" {
		t.Fatalf("resumed walks read %v, want every current value once, old3 deleted", keys)
	}
}
