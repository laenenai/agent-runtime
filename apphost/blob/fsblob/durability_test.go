package fsblob

import (
	"context"
	"reflect"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/domain"
)

// TestFsblobPutDurabilityOrder pins the crash protocol of Put: every
// directory created on the way is followed by a sync of its parent, the file
// is fsynced before the rename, and the parent directory is synced after it.
// Publish stores the blob before the registry record, so a power loss between
// the two must never leave a durable record pointing at a lost or empty
// object.
func TestFsblobPutDurabilityOrder(t *testing.T) {
	issuer := domain.Issuer("https://a.example")
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	var events []string
	store.durability = func(event string) { events = append(events, event) }

	// A fresh store: three directories are created (bundles, bundles/v1,
	// bundles/v1/<app>), each followed by a parent sync, then the durable
	// write tail.
	first := blob.KeyFor(issuer, domain.SkillHash("sha256:1111111111111111111111111111111111111111111111111111111111111111"))
	if err := store.Put(context.Background(), first, []byte("first")); err != nil {
		t.Fatalf("Put(first): %v", err)
	}
	wantFresh := []string{
		"mkdir", "sync-parent",
		"mkdir", "sync-parent",
		"mkdir", "sync-parent",
		"sync-file", "rename", "sync-dir",
	}
	if !reflect.DeepEqual(events, wantFresh) {
		t.Fatalf("fresh Put durability sequence = %v, want %v", events, wantFresh)
	}

	// The same issuer's second object: the directories exist, so only the
	// file sync, the rename and the directory sync remain, in that order.
	events = nil
	second := blob.KeyFor(issuer, domain.SkillHash("sha256:2222222222222222222222222222222222222222222222222222222222222222"))
	if err := store.Put(context.Background(), second, []byte("second")); err != nil {
		t.Fatalf("Put(second): %v", err)
	}
	wantTail := []string{"sync-file", "rename", "sync-dir"}
	if !reflect.DeepEqual(events, wantTail) {
		t.Fatalf("warm Put durability sequence = %v, want %v", events, wantTail)
	}
}
