package node_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/keyring/keymanager/local"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/node"
	"github.com/laenenai/agent-runtime/internal/sandbox/node/nodetest"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestLocalManager runs the conformance suite every sandbox backend must
// pass. The local backend isolates sessions from each other but shares the
// host kernel and filesystem, so it does not claim to be isolated.
func TestLocalManager(t *testing.T) {
	nodetest.RunVMManagerSuite(t, func(t *testing.T) node.VMManager {
		return node.NewLocalManager(t.TempDir())
	}, nodetest.Options{Isolated: false})
}

func TestCreateAssignsAndStagesFiles(t *testing.T) {
	// This is the restricted-identity path: the daemon connects as node-a and
	// must be able to claim a session, stage its input and publish a result
	// using only that user's NATS permissions. The core connection performs
	// the runtime's setup and publishes the session.
	dev := testenv.NATSDevConfig(t)
	coreNC, js := dev.Core(t)
	nc := dev.Connect(t, "node-a")
	nodeJS, err := jetstream.New(nc)
	must(t, err)
	putObject(t, js, testTenantKey, "th1", "uploads/s1/a.csv", "x,y\n1,2\n")
	startDaemon(t, nc, nodeJS, node.Config{NodeID: "a", Capacity: 2})

	res := createSession(t, js, proto.CreateMsg{
		SessionID: "s1",
		TenantKey: testTenantKey,
		Thread:    "th1",
		CommandID: "aw1",
		Files:     []proto.StageFile{{ObjectKey: "uploads/s1/a.csv", Path: "a.csv"}},
	})
	if res.Kind != proto.ResultAssigned {
		t.Errorf("kind = %q, want %q", res.Kind, proto.ResultAssigned)
	}
	if res.NodeID != "a" {
		t.Errorf("node id = %q, want %q", res.NodeID, "a")
	}
	if res.CommandID != "aw1" {
		t.Errorf("command id = %q, want %q", res.CommandID, "aw1")
	}

	r := command(t, coreNC, "a", "s1", proto.Command{JobID: "j1", Op: proto.OpReadFile, Path: "a.csv"})
	if string(r.Data) != "x,y\n1,2\n" {
		t.Errorf("staged file = %q, want %q", r.Data, "x,y\n1,2\n")
	}
}

func TestCapacityLimitsClaims(t *testing.T) {
	nc, js := testenv.NATS(t)
	startDaemon(t, nc, js, node.Config{NodeID: "n1", Capacity: 1})

	publishCreate(t, js, proto.CreateMsg{SessionID: "s1", TenantKey: testTenantKey, Thread: "th1", CommandID: "aw1"})
	publishCreate(t, js, proto.CreateMsg{SessionID: "s2", TenantKey: testTenantKey, Thread: "th2", CommandID: "aw2"})

	if _, ok := awaitAssigned(t, js, "s1", 5*time.Second); !ok {
		t.Fatal("s1 was not assigned")
	}
	// s2 is queued in the work-queue stream, but there is no free capacity.
	if res, ok := awaitAssigned(t, js, "s2", time.Second); ok {
		t.Fatalf("s2 was assigned with capacity 1 and s1 active: %+v", res)
	}

	r := command(t, nc, "n1", "s1", proto.Command{JobID: "d1", Op: proto.OpDestroy})
	if r.Error != "" {
		t.Fatalf("destroy: %q", r.Error)
	}
	if _, ok := awaitAssigned(t, js, "s2", 3*time.Second); !ok {
		t.Fatal("s2 was not assigned after s1 was destroyed")
	}
}

func TestExecStreamsAndTruncates(t *testing.T) {
	nc, js := testenv.NATS(t)
	startDaemon(t, nc, js, node.Config{NodeID: "n1", Capacity: 1})
	createSession(t, js, proto.CreateMsg{SessionID: "s1", TenantKey: testTenantKey, Thread: "th1", CommandID: "aw1"})

	var frames atomic.Int64
	var tagged atomic.Bool
	sub, err := nc.Subscribe(proto.SubjOut("n1", "s1"), func(m *nats.Msg) {
		frames.Add(1)
		var f struct {
			JobID  string `json:"job_id"`
			Stream string `json:"stream"`
			Data   string `json:"data"`
		}
		if json.Unmarshal(m.Data, &f) == nil && f.JobID == "j2" && f.Stream == "stdout" && f.Data != "" {
			tagged.Store(true)
		}
	})
	must(t, err)
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	must(t, nc.Flush())

	r := command(t, nc, "n1", "s1", proto.Command{
		JobID: "j2", Op: proto.OpExec,
		Exec: &proto.ExecRequest{Lang: "bash", Code: "head -c 100000 /dev/zero | tr '\\0' a"},
	})
	if r.Exit == nil || r.Exit.Code != 0 {
		t.Fatalf("exit = %+v, want code 0", r.Exit)
	}
	if len(r.Stdout) != proto.MaxStreamBytes {
		t.Errorf("len(stdout) = %d, want %d", len(r.Stdout), proto.MaxStreamBytes)
	}
	if !r.Truncated {
		t.Error("result not marked truncated")
	}
	if r.FullOutputKey == "" {
		t.Fatal("no full output key for truncated output")
	}
	if frames.Load() == 0 {
		t.Error("no output frames were published")
	}
	if !tagged.Load() {
		t.Error("no output frame carried the job id and a stdout chunk")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, err := natsx.WorkspaceBucket(ctx, js, testTenantKey, workspaceKeys(t))
	must(t, err)
	must(t, store.FinalizeStaged(ctx, testTenantKey, "th1", "aw1", r.Staged))
	full, err := readObject(ctx, store, testTenantKey, "th1", r.FullOutputKey)
	must(t, err)
	if len(full) < 100000 {
		t.Errorf("full output is %d bytes, want >= 100000", len(full))
	}
}

func TestDuplicateJobExecutesOnce(t *testing.T) {
	nc, js := testenv.NATS(t)
	startDaemon(t, nc, js, node.Config{NodeID: "n1", Capacity: 1})
	createSession(t, js, proto.CreateMsg{SessionID: "s1", TenantKey: testTenantKey, Thread: "th1", CommandID: "aw1"})

	cmd := proto.Command{
		JobID: "j3", Op: proto.OpExec,
		Exec: &proto.ExecRequest{Lang: "bash", Code: "echo x >> count.txt"},
	}
	r1 := command(t, nc, "n1", "s1", cmd)
	r2 := command(t, nc, "n1", "s1", cmd)
	if !reflect.DeepEqual(r1, r2) {
		t.Errorf("duplicate result = %+v, want the cached one %+v", r2, r1)
	}

	r := command(t, nc, "n1", "s1", proto.Command{JobID: "j4", Op: proto.OpReadFile, Path: "count.txt"})
	if string(r.Data) != "x\n" {
		t.Errorf("count.txt = %q, want one line %q", r.Data, "x\n")
	}
}

func TestExport(t *testing.T) {
	nc, js := testenv.NATS(t)
	startDaemon(t, nc, js, node.Config{NodeID: "n1", Capacity: 1})
	createSession(t, js, proto.CreateMsg{SessionID: "s1", TenantKey: testTenantKey, Thread: "th1", CommandID: "aw1"})

	const content = "<h1>hi</h1>"
	w := command(t, nc, "n1", "s1", proto.Command{JobID: "j5", Op: proto.OpWriteFile, Path: "out.html", Data: []byte(content)})
	if w.Error != "" {
		t.Fatalf("write file: %q", w.Error)
	}

	r := command(t, nc, "n1", "s1", proto.Command{JobID: "j6", Op: proto.OpExport, Thread: "th1", RunID: "r1", Path: "out.html"})
	if r.ExportKey != "artifacts/th1/r1/out.html" {
		t.Errorf("export key = %q, want %q", r.ExportKey, "artifacts/th1/r1/out.html")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, err := natsx.WorkspaceBucket(ctx, js, testTenantKey, workspaceKeys(t))
	must(t, err)
	must(t, store.FinalizeStaged(ctx, testTenantKey, "th1", "aw1", r.Staged))
	got, err := readObject(ctx, store, testTenantKey, "th1", r.ExportKey)
	must(t, err)
	if string(got) != content {
		t.Errorf("exported object = %q, want %q", got, content)
	}
}

func TestParseResultSubject(t *testing.T) {
	nodeID, sid, ok := proto.ParseResultSubject("sandbox.results.n1.s1")
	if !ok || nodeID != "n1" || sid != "s1" {
		t.Errorf("ParseResultSubject = (%q, %q, %v), want (n1, s1, true)", nodeID, sid, ok)
	}
	if _, _, ok := proto.ParseResultSubject("sandbox.results.n1"); ok {
		t.Error("ParseResultSubject accepted a subject with no session id")
	}
	for _, subj := range []string{
		"sandbox.node.n1.s1.cmd",
		"sandbox.results.*.s1",
		"sandbox.results.n1.s1.extra",
		"",
	} {
		if _, _, ok := proto.ParseResultSubject(subj); ok {
			t.Errorf("ParseResultSubject(%q) = true, want false", subj)
		}
	}
}

// TestInvalidInputsAreRefused proves the node refuses input that could reach a
// path, a subject, a bucket or an object key outside its own workspace. A
// rejected create is terminated rather than retried; a rejected command is not
// accepted.
func TestInvalidInputsAreRefused(t *testing.T) {
	nc, js := testenv.NATS(t)
	startDaemon(t, nc, js, node.Config{NodeID: "n1", Capacity: 2})

	// A session ID that climbs out of the workspace, and a tenant key that is
	// not well-formed, both leave the work queue for good. A typed key cannot
	// be malformed, so the tenant case is the raw form a bad publisher could
	// send; the node refuses it when it decodes the message.
	publishCreate(t, js, proto.CreateMsg{SessionID: "../escape", TenantKey: testTenantKey, Thread: "th1", CommandID: "aw1"})
	awaitQueueDrained(t, js)
	badKey := []byte(`{"session_id":"s0","tenant_key":"../t1","thread":"th1","command_id":"aw2"}`)
	pctx, pcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer pcancel()
	if _, err := js.Publish(pctx, proto.SubjCreate, badKey, jetstream.WithMsgID("s0")); err != nil {
		t.Fatalf("publish malformed create: %v", err)
	}
	awaitQueueDrained(t, js)

	// A create with no workspace key is terminated too: the node could stage
	// no inputs and write no archive, and it must not invent a key.
	keyless := proto.CreateMsg{V: proto.ProtocolVersion, SessionID: "s2", TenantKey: testTenantKey, Thread: "th1", CommandID: "aw4"}
	keylessBody, err := proto.EncodeCreateMsg(keyless)
	must(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := js.Publish(ctx, proto.SubjCreate, keylessBody, jetstream.WithMsgID(keyless.SessionID)); err != nil {
		t.Fatalf("publish keyless create: %v", err)
	}
	awaitQueueDrained(t, js)

	// A create whose key belongs to another thread is terminated as well.
	publishCreate(t, js, proto.CreateMsg{
		SessionID: "s3", TenantKey: testTenantKey, Thread: "th1", CommandID: "aw5",
		WorkspaceKey: threadKey(t, js, testTenantKey, "th2"),
	})
	awaitQueueDrained(t, js)

	// The node is still healthy and claims a valid session afterwards.
	createSession(t, js, proto.CreateMsg{SessionID: "s1", TenantKey: testTenantKey, Thread: "th1", CommandID: "aw3"})

	for _, cmd := range []proto.Command{
		{JobID: "j1", Op: proto.OpExport, Path: "../x"},
		{JobID: "j2", Op: proto.OpReadFile, Path: "/etc/passwd"},
		{JobID: "j/3", Op: proto.OpReadFile, Path: "a.csv"},
	} {
		if ack := requestAck(t, nc, "n1", "s1", cmd); ack.Accepted {
			t.Errorf("accepted command with job %q and path %q", cmd.JobID, cmd.Path)
		}
	}

	// A command carrying another thread's key is refused: the session holds
	// one thread's DEK and must not act as another.
	mismatched := proto.Command{
		JobID: "j4", Op: proto.OpArchive, Thread: "th1",
		WorkspaceKey: threadKey(t, js, testTenantKey, "th2"),
	}
	if ack := requestAck(t, nc, "n1", "s1", mismatched); ack.Accepted {
		t.Error("accepted a command carrying another thread's workspace key")
	}
}

// TestUnversionedOrUnnamedInputsAreRefused (R3 Task 16c, M5): a create or a
// command of another protocol version, and a command with no valid command
// id, are refused before anything runs.
func TestUnversionedOrUnnamedInputsAreRefused(t *testing.T) {
	nc, js := testenv.NATS(t)
	startDaemon(t, nc, js, node.Config{NodeID: "n1", Capacity: 2})

	for _, v := range []int{0, proto.ProtocolVersion + 1} {
		cm := proto.CreateMsg{
			V: v, SessionID: fmt.Sprintf("sv%d", v), TenantKey: testTenantKey, Thread: "th1", CommandID: "c1",
			WorkspaceKey: threadKey(t, js, testTenantKey, "th1"),
		}
		b, err := proto.EncodeCreateMsg(cm)
		must(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if _, err := js.Publish(ctx, proto.SubjCreate, b, jetstream.WithMsgID(cm.SessionID)); err != nil {
			cancel()
			t.Fatalf("publish create: %v", err)
		}
		cancel()
		awaitQueueDrained(t, js)
		if _, ok := awaitAssigned(t, js, cm.SessionID, time.Second); ok {
			t.Errorf("a create of protocol version %d was claimed", v)
		}
	}

	createSession(t, js, proto.CreateMsg{SessionID: "s1", TenantKey: testTenantKey, Thread: "th1", CommandID: "c1"})
	for name, cmd := range map[string]proto.Command{
		"version 0":          {V: 0, JobID: "j1", SessionID: "s1", CommandID: "c2", Op: proto.OpList},
		"version too new":    {V: proto.ProtocolVersion + 1, JobID: "j2", SessionID: "s1", CommandID: "c3", Op: proto.OpList},
		"no command id":      {V: proto.ProtocolVersion, JobID: "j3", SessionID: "s1", Op: proto.OpList},
		"invalid command id": {V: proto.ProtocolVersion, JobID: "j4", SessionID: "s1", CommandID: "../c", Op: proto.OpList},
	} {
		b, err := proto.EncodeCommand(cmd)
		must(t, err)
		if ack := requestRaw(t, nc, "n1", "s1", b); ack.Accepted {
			t.Errorf("accepted a command with %s", name)
		}
	}
	if r := command(t, nc, "n1", "s1", proto.Command{JobID: "j5", Op: proto.OpList}); r.V != proto.ProtocolVersion || r.CommandID != "cmd-j5" {
		t.Errorf("result version %d, command id %q; want %d and the command's own", r.V, r.CommandID, proto.ProtocolVersion)
	}
}

func TestHeartbeatPublishesNodeState(t *testing.T) {
	nc, js := testenv.NATS(t)
	startDaemon(t, nc, js, node.Config{NodeID: "n1", Capacity: 2})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	kv, err := js.KeyValue(ctx, natsx.KVSandboxNodes)
	must(t, err)

	deadline := time.Now().Add(3 * time.Second)
	for {
		entry, err := kv.Get(ctx, "n1")
		if err == nil {
			var hb struct {
				Node     string `json:"node"`
				Capacity int    `json:"capacity"`
				Active   int    `json:"active"`
			}
			must(t, json.Unmarshal(entry.Value(), &hb))
			if hb.Node != "n1" || hb.Capacity != 2 {
				t.Errorf("heartbeat = %+v, want node n1 capacity 2", hb)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no heartbeat for n1: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// startDaemon runs a daemon on the local backend until the test ends.
func startDaemon(t *testing.T, nc *nats.Conn, js jetstream.JetStream, cfg node.Config) {
	t.Helper()
	d := node.New(cfg, nc, js, node.NewLocalManager(t.TempDir()))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := d.Run(ctx); err != nil {
			t.Logf("sandboxd: %v", err)
		}
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("sandboxd did not stop")
		}
	})
}

// putObject stages an input in the tenant's workspace bucket, as the core
// would before asking for a sandbox. The thread is the one the CreateMsg will
// name, not a segment of the object key.
func putObject(t *testing.T, js jetstream.JetStream, tenantKey tenancy.Key, thread, key, data string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, err := natsx.WorkspaceBucket(ctx, js, tenantKey, workspaceKeys(t))
	must(t, err)
	if _, err := store.Put(ctx, tenantKey, thread, key, strings.NewReader(data)); err != nil {
		t.Fatalf("put object %s: %v", key, err)
	}
}

// readObject reads one sealed workspace object.
func readObject(ctx context.Context, store *natsx.SealedStore, tenantKey tenancy.Key, thread, key string) ([]byte, error) {
	rc, err := store.Get(ctx, tenantKey, thread, key)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(rc)
}

// testTenantKey is the tenant key the node tests address: one fixed issuer and
// tenant, so the bucket a test opens is the one the CreateMsg names.
var testTenantKey = tenancy.KeyFor("https://issuer.test", "t1")

// workspaceKeys is the key manager the node tests share between the messages
// they build and the assertions they make. An in-memory keyring is enough:
// the node never sees it, and the DEK it needs travels in the message.
var (
	workspaceKeysOnce sync.Once
	workspaceKeysKM   keyring.KeyManager
	workspaceKeysErr  error
)

func workspaceKeys(t *testing.T) keyring.KeyManager {
	t.Helper()
	workspaceKeysOnce.Do(func() {
		workspaceKeysKM, workspaceKeysErr = local.Open(context.Background(), local.Config{
			RootKey: []byte("node-tests-workspace-root-key-0001"),
			Store:   local.NewMemKEKStore(),
		})
	})
	if workspaceKeysErr != nil {
		t.Fatalf("workspace keys: %v", workspaceKeysErr)
	}
	return workspaceKeysKM
}

// threadKey mints or recovers the thread's workspace key in the test's own
// bucket, exactly as the runtime does before publishing a CreateMsg.
func threadKey(t *testing.T, js jetstream.JetStream, tenantKey tenancy.Key, thread string) *proto.ThreadKey {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, err := natsx.WorkspaceBucket(ctx, js, tenantKey, workspaceKeys(t))
	must(t, err)
	dek, wrapped, err := store.ThreadKey(ctx, thread)
	must(t, err)
	return proto.NewThreadKey(dek, wrapped)
}

func publishCreate(t *testing.T, js jetstream.JetStream, msg proto.CreateMsg) {
	t.Helper()
	if msg.V == 0 {
		msg.V = proto.ProtocolVersion
	}
	if msg.WorkspaceKey == nil && !msg.TenantKey.IsZero() && natsx.ValidID(msg.Thread) {
		msg.WorkspaceKey = threadKey(t, js, msg.TenantKey, msg.Thread)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, err := proto.EncodeCreateMsg(msg)
	must(t, err)
	if _, err := js.Publish(ctx, proto.SubjCreate, b, jetstream.WithMsgID(msg.SessionID)); err != nil {
		t.Fatalf("publish create %s: %v", msg.SessionID, err)
	}
}

// createSession publishes a CreateMsg and waits for the node's assignment.
func createSession(t *testing.T, js jetstream.JetStream, msg proto.CreateMsg) proto.Result {
	t.Helper()
	publishCreate(t, js, msg)
	res, ok := awaitAssigned(t, js, msg.SessionID, 10*time.Second)
	if !ok {
		t.Fatalf("session %s was not assigned", msg.SessionID)
	}
	return res
}

// awaitAssigned replays the results stream and reports whether sid was
// assigned within d.
func awaitAssigned(t *testing.T, js jetstream.JetStream, sid string, d time.Duration) (proto.Result, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d+10*time.Second)
	defer cancel()
	cons, err := js.OrderedConsumer(ctx, natsx.StreamSandboxResults, jetstream.OrderedConsumerConfig{})
	must(t, err)

	deadline := time.Now().Add(d)
	for {
		wait := time.Until(deadline)
		if wait <= 0 {
			return proto.Result{}, false
		}
		m, err := cons.Next(jetstream.FetchMaxWait(wait))
		if err != nil {
			return proto.Result{}, false
		}
		var r proto.Result
		if json.Unmarshal(m.Data(), &r) != nil {
			continue
		}
		if r.Kind == proto.ResultAssigned && r.SessionID == sid {
			return r, true
		}
	}
}

// command sends a command to a session and waits for its result.
func command(t *testing.T, nc *nats.Conn, nodeID, sid string, cmd proto.Command) proto.Result {
	t.Helper()
	cmd.SessionID = sid
	cmd = versioned(cmd)

	sub, err := nc.SubscribeSync(proto.SubjResult(nodeID, sid))
	must(t, err)
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	must(t, nc.Flush())

	b, err := proto.EncodeCommand(cmd)
	must(t, err)
	reply, err := nc.Request(proto.SubjCmd(nodeID, sid), b, 5*time.Second)
	if err != nil {
		t.Fatalf("command %s: %v", cmd.JobID, err)
	}
	var ack proto.Ack
	must(t, json.Unmarshal(reply.Data, &ack))
	if !ack.Accepted {
		t.Fatalf("command %s not accepted: %s", cmd.JobID, ack.Error)
	}

	deadline := time.Now().Add(15 * time.Second)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			t.Fatalf("no result for job %s", cmd.JobID)
		}
		m, err := sub.NextMsg(remaining)
		if err != nil {
			t.Fatalf("result for job %s: %v", cmd.JobID, err)
		}
		var r proto.Result
		if json.Unmarshal(m.Data, &r) != nil {
			continue
		}
		if r.Kind == proto.ResultCommand && r.JobID == cmd.JobID {
			return r
		}
	}
}

// awaitQueueDrained waits until the session work queue holds no message. A
// message the daemon terminated is deleted; one it negative-acked with a delay
// stays in the queue.
func awaitQueueDrained(t *testing.T, js jetstream.JetStream) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := js.Stream(ctx, natsx.StreamSandboxSessions)
	must(t, err)
	deadline := time.Now().Add(2 * time.Second)
	for {
		info, err := stream.Info(ctx)
		must(t, err)
		if info.State.Msgs == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("work queue still holds %d message(s)", info.State.Msgs)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// requestAck sends a command and returns the node's reply without waiting for
// a result.
func requestAck(t *testing.T, nc *nats.Conn, nodeID, sid string, cmd proto.Command) proto.Ack {
	t.Helper()
	cmd.SessionID = sid
	b, err := proto.EncodeCommand(versioned(cmd))
	must(t, err)
	return requestRaw(t, nc, nodeID, sid, b)
}

// versioned fills a test command's protocol version and command id when the
// test left them out.
func versioned(cmd proto.Command) proto.Command {
	if cmd.V == 0 {
		cmd.V = proto.ProtocolVersion
	}
	if cmd.CommandID == "" {
		cmd.CommandID = "cmd-" + strings.ReplaceAll(cmd.JobID, "/", "-")
	}
	return cmd
}

// requestRaw sends raw command bytes and returns the node's reply.
func requestRaw(t *testing.T, nc *nats.Conn, nodeID, sid string, b []byte) proto.Ack {
	t.Helper()
	msg, err := nc.Request(proto.SubjCmd(nodeID, sid), b, 5*time.Second)
	if err != nil {
		t.Fatalf("command: %v", err)
	}
	var ack proto.Ack
	must(t, json.Unmarshal(msg.Data, &ack))
	return ack
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
