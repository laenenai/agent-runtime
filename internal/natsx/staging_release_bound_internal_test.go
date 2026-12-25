package natsx

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// stagingBacklogNATS starts an in-process JetStream server private to this
// test. The external test package uses testenv for this; testenv imports
// natsx, so an internal test cannot.
func stagingBacklogNATS(t *testing.T) jetstream.JetStream {
	t.Helper()
	srv, err := server.NewServer(&server.Options{
		Host: "127.0.0.1", Port: -1, JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	if !srv.ReadyForConnections(10 * time.Second) {
		t.Fatal("NATS server not ready")
	}
	t.Cleanup(srv.Shutdown)
	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	return js
}

// TestStagingPendingReleaseBacklogIsBounded proves a full pending-release
// backlog refuses a new release intent — the Delete or finalize that needs
// one — with the retryable ErrStagingReleaseBacklog rather than dropping the
// intent, while replays and other buckets stay admitted so the backlog can
// always drain.
func TestStagingPendingReleaseBacklogIsBounded(t *testing.T) {
	oldBound := maxPendingStagingReleases
	maxPendingStagingReleases = 2
	t.Cleanup(func() { maxPendingStagingReleases = oldBound })
	js := stagingBacklogNATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := EnsureStreams(ctx, js, 1); err != nil {
		t.Fatal(err)
	}
	const bucket = "stage-bounded"
	const session = "unscoped"
	fill := []string{"0123456789ABCDEFGHJKM1", "0123456789ABCDEFGHJKM2"}
	for _, id := range fill {
		if err := PrepareStagingRelease(ctx, js, bucket, session, id); err != nil {
			t.Fatal(err)
		}
	}
	// A new intent past the bound is refused, not dropped: without the
	// refusal the release would proceed with no durable retry key.
	const refused = "0123456789ABCDEFGHJKM3"
	if err := PrepareStagingRelease(ctx, js, bucket, session, refused); !errors.Is(err, ErrStagingReleaseBacklog) {
		t.Fatalf("new intent past the backlog bound = %v, want ErrStagingReleaseBacklog", err)
	}
	// The same refusal reaches the Delete/finalize release path.
	if err := ReleaseRetiredStaging(ctx, js, bucket, "th1/claim1/"+refused, refused); !errors.Is(err, ErrStagingReleaseBacklog) {
		t.Fatalf("release past the backlog bound = %v, want ErrStagingReleaseBacklog", err)
	}
	// The bound is per bucket: another bucket's backlog is independent.
	if err := PrepareStagingRelease(ctx, js, "stage-other", session, refused); err != nil {
		t.Fatalf("other bucket refused by this bucket's backlog: %v", err)
	}
	// Replaying an intent that already exists is always admitted; the
	// backlog must stay drainable or the bound would deadlock the sweep.
	if err := PrepareStagingRelease(ctx, js, bucket, session, fill[0]); err != nil {
		t.Fatalf("replay past the backlog bound = %v, want admitted", err)
	}
	// Draining one record makes room for the next new intent again.
	if err := releaseStagingClaimObject(ctx, js, bucket, session, fill[1]); err != nil {
		t.Fatalf("drain one backlog record: %v", err)
	}
	if err := PrepareStagingRelease(ctx, js, bucket, session, refused); err != nil {
		t.Fatalf("new intent after draining = %v, want admitted", err)
	}
}
