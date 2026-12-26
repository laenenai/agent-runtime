package natsx

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// This file pins the resolve of an ambiguous meta commit on the production
// replication topology: an in-process three-node JetStream cluster, where
// $JS.API.DIRECT.GET can be answered from a replica's own state and the
// leader-handled $JS.API.STREAM.MSG.GET read is genuinely forwarded to the
// stream's leader.

// putVerifyClusterServer is one node of the in-process cluster: its
// configured name and its client URL.
type putVerifyClusterServer struct {
	name string
	url  string
}

// putVerifyCluster starts an in-process three-node JetStream cluster
// private to t: the smallest topology whose direct gets can be answered by
// a replica rather than the only server, and the production shape (R3) of
// every replicated object stream. A JetStream cluster server refuses to
// start without a configured route, so every server's cluster port is
// picked before any of them starts and each server points at the next
// one's. Every server is shut down on cleanup.
func putVerifyCluster(t *testing.T) []putVerifyClusterServer {
	t.Helper()
	ports := make([]int, 3)
	listeners := make([]net.Listener, 3)
	for i := range listeners {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners[i] = l
		ports[i] = l.Addr().(*net.TCPAddr).Port
	}
	for _, l := range listeners {
		_ = l.Close()
	}
	var out []putVerifyClusterServer
	for i := range 3 {
		opts := &server.Options{
			// The name must be unique and stable: the test below picks a
			// non-leader server by it. Without one, a clustered JetStream
			// server refuses to start at all.
			ServerName: fmt.Sprintf("put-verify-%d", i),
			Host:       "127.0.0.1", Port: -1,
			JetStream: true, StoreDir: t.TempDir(),
			Cluster: server.ClusterOpts{Name: "put-verify", Host: "127.0.0.1", Port: ports[i]},
			NoLog:   true, NoSigs: true,
		}
		opts.Routes = server.RoutesFromStr(fmt.Sprintf("nats://127.0.0.1:%d", ports[(i+1)%3]))
		srv, err := server.NewServer(opts)
		if err != nil {
			t.Fatal(err)
		}
		go srv.Start()
		if !srv.ReadyForConnections(10 * time.Second) {
			t.Fatalf("cluster server %d not ready", i)
		}
		t.Cleanup(srv.Shutdown)
		out = append(out, putVerifyClusterServer{name: opts.ServerName, url: srv.ClientURL()})
	}
	return out
}

// clusterChunkMessages counts the chunk messages one clustered stream holds
// under one object NUID's chunk subject.
func clusterChunkMessages(t *testing.T, js jetstream.JetStream, bucket, nuid string) uint64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := js.Stream(ctx, "OBJ_"+bucket)
	if err != nil {
		t.Fatal(err)
	}
	subject := objectChunkSubject(bucket, nuid)
	info, err := stream.Info(ctx, jetstream.WithSubjectFilter(subject))
	if err != nil {
		t.Fatal(err)
	}
	return info.State.Subjects[subject]
}

// TestVerifiedPutResolvesCommitOnReplicatedStream is the R3 guard of the
// review's critical fix: on a real three-node cluster — where the direct
// get a lagging replica answers exists structurally, since every object
// stream is created with AllowDirect — the meta's acknowledgement is
// dropped after the server committed it, and the write must still resolve
// to success through the leader-handled read: the object reads back intact
// through nats.go's own digest-verifying reader and the replaced version is
// retired. The deterministic stale-replica proof is
// TestVerifiedPutResolveReadsThroughTheLeader; this test pins that the
// leader-handled form works against the real clustered JetStream API.
func TestVerifiedPutResolvesCommitOnReplicatedStream(t *testing.T) {
	servers := putVerifyCluster(t)
	nc, err := nats.Connect(servers[0].url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// The bucket in the production object-stream shape: file storage, three
	// replicas, AllowDirect (nats.go's object stores are always created
	// with it). Until the cluster's metadata layer has elected a leader
	// the request has no responder, so the creation is retried within the
	// bound instead of failing the test on a slow election.
	const bucket = "ws-cluster"
	var raw jetstream.ObjectStore
	for attempt := time.Now(); ; {
		cctx, ccancel := context.WithTimeout(ctx, 5*time.Second)
		raw, err = js.CreateOrUpdateObjectStore(cctx, jetstream.ObjectStoreConfig{
			Bucket: bucket, Storage: jetstream.FileStorage, Replicas: 3,
		})
		ccancel()
		if err == nil || time.Since(attempt) > 30*time.Second {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("create the R3 object stream: %v", err)
	}

	// The writer connects to a server that is not the stream's leader, so
	// the resolve's leader-handled read is genuinely forwarded: a direct
	// get from this connection would be answered by the local replica.
	stream, err := js.Stream(ctx, "OBJ_"+bucket)
	if err != nil {
		t.Fatal(err)
	}
	sinfo, err := stream.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	writerURL := servers[1].url
	if sinfo.Cluster != nil {
		for _, candidate := range servers {
			if candidate.name != sinfo.Cluster.Leader {
				writerURL = candidate.url
				break
			}
		}
	}
	writerNC, err := nats.Connect(writerURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writerNC.Close)
	writerJS, err := jetstream.New(writerNC)
	if err != nil {
		t.Fatal(err)
	}

	const name = "uploads/lost-meta-ack-r3"
	previous := verifiedPayload("previous-version", 300<<10)
	prevInfo, prevSeq, err := VerifiedPut(ctx, writerJS, bucket, jetstream.ObjectMeta{Name: name}, bytes.NewReader(previous))
	if err != nil {
		t.Fatalf("write previous version on the R3 stream: %v", err)
	}
	// Let the replicas converge: the next write's baseline read travels
	// through the direct path from the connected (non-leader) server, and a
	// momentary lag there would refuse the compare-and-set publish instead
	// of exercising the resolve this test is about.
	// Read through the writer's own connection: NATS prefers the local
	// replica's direct-get responder, so this observes the writer's server,
	// and the sequence must be the committed one, not merely present.
	writerStream, err := writerJS.Stream(ctx, "OBJ_"+bucket)
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; {
		if msg, err := writerStream.GetLastMsgForSubject(ctx, objectMetaSubject(bucket, name)); err == nil && msg.Sequence == prevSeq {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the connected replica never saw the previous version's meta")
		}
		time.Sleep(50 * time.Millisecond)
	}

	armVerifiedAckWait(t, 250*time.Millisecond)
	disarm, _ := armVerifiedMetaReplyDrop(t)
	payload := verifiedPayload("lost-meta-ack-r3", 300<<10)
	info, seq, err := VerifiedPut(ctx, writerJS, bucket, jetstream.ObjectMeta{Name: name}, bytes.NewReader(payload))
	disarm()
	if err != nil {
		t.Fatalf("write whose meta acknowledgement was lost on the R3 stream: %v", err)
	}

	// The committed object reads back intact through nats.go's own reader,
	// which verifies the digest at end of stream, and the meta names this
	// write.
	got, rerr := raw.GetBytes(ctx, name)
	if rerr != nil {
		t.Fatalf("read the committed object: %v", rerr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("committed object = %d bytes, want the written %d", len(got), len(payload))
	}
	current, gerr := raw.GetInfo(ctx, name)
	if gerr != nil || current.NUID != info.NUID {
		t.Fatalf("committed meta = %+v (%v), want nuid %q", current, gerr, info.NUID)
	}
	// The reported sequence is the committed meta's stream sequence.
	msg, merr := stream.GetLastMsgForSubject(ctx, objectMetaSubject(bucket, name))
	if merr != nil {
		t.Fatal(merr)
	}
	if seq != msg.Sequence {
		t.Fatalf("reported sequence = %d, want the committed meta's %d", seq, msg.Sequence)
	}
	// The previous version was retired once the commit proved durable.
	if held := clusterChunkMessages(t, js, bucket, prevInfo.NUID); held != 0 {
		t.Fatalf("the resolved commit left %d retired chunk messages behind", held)
	}
}
