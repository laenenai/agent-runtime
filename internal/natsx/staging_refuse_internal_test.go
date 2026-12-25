package natsx

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/keyring/keymanager/local"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// refuseTestKeys builds the in-process key manager the core-side store needs.
// testenv cannot be imported from this internal test package, so the store
// helpers outside get their key manager here instead.
func refuseTestKeys(ctx context.Context, t *testing.T) keyring.KeyManager {
	t.Helper()
	root := make([]byte, local.MinRootKeyLen)
	if _, err := rand.Read(root); err != nil {
		t.Fatal(err)
	}
	km, err := local.Open(ctx, local.Config{RootKey: root, Store: local.NewMemKEKStore()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = km.Close() })
	return km
}

// countPendingStagingReleaseKeys counts the durable release intents in the
// staging registry. The prefix matches the current and the previous key
// format alike and no other registry key, so the helper needs no knowledge of
// the key derivation.
func countPendingStagingReleaseKeys(ctx context.Context, t *testing.T, js jetstream.JetStream) int {
	t.Helper()
	kv, err := stagingKV(ctx, js)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := kv.Keys(ctx)
	if errors.Is(err, jetstream.ErrNoKeysFound) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, key := range keys {
		if strings.HasPrefix(key, "pending") {
			count++
		}
	}
	return count
}

// TestRefusedFinalizeRecordsReleaseIntentBeforePurge pins the refuse path's
// write order: a digest refusal may purge the claim's staged chunks and
// release its reserved quota only after the durable release intent exists. A
// full backlog must therefore refuse the refusal itself — with the retryable
// ErrStagingReleaseBacklog, never with the terminal digest verdict — and keep
// the chunks and the reservation for a redelivery that completes the refusal
// once the backlog drains.
func TestRefusedFinalizeRecordsReleaseIntentBeforePurge(t *testing.T) {
	t.Setenv("STAGING_MAX_BYTES", "1048576")
	t.Setenv("STAGING_MAX_OBJECTS", "1")
	oldBound := maxPendingStagingReleases
	maxPendingStagingReleases = 2
	t.Cleanup(func() { maxPendingStagingReleases = oldBound })
	js := stagingBacklogNATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := EnsureStreams(ctx, js, 1); err != nil {
		t.Fatal(err)
	}
	tk := tenancy.KeyFor("https://issuer.test", "refuse")
	core, err := WorkspaceBucket(ctx, js, tk, refuseTestKeys(ctx, t))
	if err != nil {
		t.Fatal(err)
	}
	dek, wrapped, err := core.ThreadKey(ctx, "th1")
	if err != nil {
		t.Fatal(err)
	}
	base, err := WorkspaceBucket(ctx, js, tk, nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := base.WithSessionKey("th1", "claim1", dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	staged, err := node.Put(ctx, tk, "th1", "outputs/refused", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Split(staged.Staged.Staging, "/")[2]
	bad := *staged.Staged
	bad.Digest = "SHA-256=" + base64.URLEncoding.EncodeToString(make([]byte, 32))
	bucket := "stage-" + tk.String()
	session := stagingSessionTag("th1", "claim1")
	fill := []string{"0123456789ABCDEFGHJKM1", "0123456789ABCDEFGHJKM2"}
	for _, filler := range fill {
		if err := PrepareStagingRelease(ctx, js, bucket, session, filler); err != nil {
			t.Fatal(err)
		}
	}

	// The full backlog refuses the refusal itself, transiently: nothing is
	// purged, the reservation stands and no intent exists for the object.
	err = core.FinalizeStaged(ctx, tk, "th1", "claim1", &bad)
	if !errors.Is(err, ErrStagingReleaseBacklog) {
		t.Fatalf("refused finalize with a full backlog = %v, want ErrStagingReleaseBacklog", err)
	}
	if errors.Is(err, ErrObjectDigest) {
		t.Fatal("the digest verdict became final while the release intent was unrecorded")
	}
	stream, err := js.Stream(ctx, "OBJ_"+bucket)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.GetLastMsgForSubject(ctx, "$O."+bucket+".C."+id); err != nil {
		t.Fatalf("the unrecorded refusal already purged the staged chunks: %v", err)
	}
	reserved, err := stagingIDReserved(ctx, js, bucket, session, id)
	if err != nil || !reserved {
		t.Fatalf("staged usage after the unrecorded refusal = reserved %v, %v; want kept", reserved, err)
	}
	if got := countPendingStagingReleaseKeys(ctx, t, js); got != len(fill) {
		t.Fatalf("pending release keys after the unrecorded refusal = %d, want the %d backlog fillers", got, len(fill))
	}

	// Once the backlog drains, the redelivery completes the refusal: the
	// digest verdict becomes final, and the chunks and the quota are gone.
	if err := releaseStagingClaimObject(ctx, js, bucket, session, fill[1]); err != nil {
		t.Fatal(err)
	}
	err = core.FinalizeStaged(ctx, tk, "th1", "claim1", &bad)
	if !errors.Is(err, ErrObjectDigest) {
		t.Fatalf("redelivered refused finalize = %v, want ErrObjectDigest", err)
	}
	if _, err := stream.GetLastMsgForSubject(ctx, "$O."+bucket+".C."+id); !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatalf("the completed refusal left staged chunks: %v", err)
	}
	reserved, err = stagingIDReserved(ctx, js, bucket, session, id)
	if err != nil || reserved {
		t.Fatalf("staged usage after the completed refusal = reserved %v, %v; want released", reserved, err)
	}
	if got := countPendingStagingReleaseKeys(ctx, t, js); got != len(fill)-1 {
		t.Fatalf("pending release keys after the completed refusal = %d, want %d", got, len(fill)-1)
	}

	// The released slot is claim quota again, and no intent stays behind.
	second, err := node.Put(ctx, tk, "th1", "outputs/second", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, tk, "th1", "claim1", second.Staged); err != nil {
		t.Fatalf("the refused finalize leaked claim quota: %v", err)
	}
	if err := releaseStagingClaimObject(ctx, js, bucket, session, fill[0]); err != nil {
		t.Fatal(err)
	}
	if got := countPendingStagingReleaseKeys(ctx, t, js); got != 0 {
		t.Fatalf("pending release keys after the drain = %d, want 0", got)
	}
}
