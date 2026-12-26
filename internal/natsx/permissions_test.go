package natsx_test

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestDevAndLabSharedIdentityPermissionsMatch loads both committed configs and
// pins every shared identity's complete permission set. Only explicitly named
// development reset/test administrators may be absent from the lab config.
func TestDevAndLabSharedIdentityPermissionsMatch(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	lab := testenv.NATSLabConfig(t)
	devOnly := map[string]bool{
		"core-reset": true, "keys-reset": true, "skills-reset": true, "skills-test-admin": true,
	}
	for _, username := range dev.Users() {
		if devOnly[username] {
			continue
		}
		t.Run(username, func(t *testing.T) {
			devPermissions := dev.User(t, username).Permissions
			labPermissions := lab.User(t, username).Permissions
			if !reflect.DeepEqual(devPermissions, labPermissions) {
				t.Fatalf("shared identity permissions drifted between dev and lab")
			}
		})
	}
	for _, config := range []struct {
		name string
		env  *testenv.DevConfig
	}{{"dev", dev}, {"lab", lab}} {
		t.Run(config.name, func(t *testing.T) {
			for _, subject := range []string{"sandbox.results.n1.s1", "sandbox.node.n1.s1.cmd", "sandbox.node.n1.s1.archived", "$O.ws-tenant.C.nuid", "$KV.controls.kill"} {
				assertPublishDenied(t, config.env, "bridge", subject)
			}
			for _, node := range []string{"node-dev-1", "node-a", "node-b"} {
				assertPublishDenied(t, config.env, node, "$O.ws-tenant.M.bmFtZQ")
				assertPublishDenied(t, config.env, node, "$JS.API.STREAM.PURGE.OBJ_ws-tenant")
			}
		})
	}
}

// assertStreamMsgGetAllowed proves one identity may publish the
// leader-handled stream message read — the request VerifiedPut's resolve
// sends when a meta commit's outcome is ambiguous — for one object stream,
// by sending it and requiring the server's answer. A denied publish never
// reaches the JetStream API: the round trip times out with the permissions
// violation recorded on the connection, exactly like any other denied
// publish.
func assertStreamMsgGetAllowed(t *testing.T, dev *testenv.DevConfig, identity, bucket string) {
	t.Helper()
	probe := "$O." + bucket + ".M." + base64.URLEncoding.EncodeToString([]byte("resolve-probe"))
	nc := dev.Connect(t, identity)
	resp, err := nc.Request("$JS.API.STREAM.MSG.GET.OBJ_"+bucket,
		[]byte(`{"last_by_subj":"`+probe+`"}`), 5*time.Second)
	if isPermissionViolation(nc.LastError()) || (err != nil && isPermissionViolation(err)) {
		t.Fatalf("%s leader read on OBJ_%s denied: %v", identity, bucket, nc.LastError())
	}
	if err != nil {
		t.Fatalf("%s leader read on OBJ_%s: %v", identity, bucket, err)
	}
	if len(resp.Data) == 0 {
		t.Fatalf("%s leader read on OBJ_%s got an empty reply", identity, bucket)
	}
	// Whatever the answer says about the probe subject — no message is
	// committed there — a reply at all proves the publish was permitted and
	// the JetStream API served it.
}

// TestVerifiedPutResolveReadAllowedForItsWriters pins the leader-handled
// resolve read's permission in BOTH configs, for every identity whose code
// path calls VerifiedPut: the runtime and the gateway on CORE (workspace
// writes and the finalize copy), runtime-keys (held state) and
// runtime-skills (the shared skill store). Without the grant, any ambiguous
// meta commit — a lost acknowledgement, a lost compare-and-set race —
// degrades into an unresolvable refusal the caller can only retry forever.
// Nodes stage chunks only and never resolve a meta commit; their broader
// MSG.GET grant is pinned by the other permission tests.
func TestVerifiedPutResolveReadAllowedForItsWriters(t *testing.T) {
	for _, config := range []struct {
		name string
		env  *testenv.DevConfig
	}{{"dev", testenv.NATSDevConfig(t)}, {"lab", testenv.NATSLabConfig(t)}} {
		t.Run(config.name, func(t *testing.T) {
			dev := config.env
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			tk := tenancy.KeyFor("https://issuer.test", "t1")

			// CORE: the runtime writes workspace objects and finalizes
			// staged ones into them; the gateway writes dev-file uploads.
			// Both resolve on the tenant's workspace stream — for the
			// gateway through its exact per-tenant grant.
			_, rjs := dev.Core(t)
			if _, err := natsx.WorkspaceBucket(ctx, rjs, tk, testKeysContext(ctx, t)); err != nil {
				t.Fatalf("create the workspace: %v", err)
			}
			for _, identity := range []string{"runtime", "apigw"} {
				t.Run(identity, func(t *testing.T) {
					assertStreamMsgGetAllowed(t, dev, identity, "ws-"+tk.String())
				})
			}

			// KEYS: held state resolves on the tenant's held stream.
			keysJS, err := jetstream.New(dev.Connect(t, "runtime-keys"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := keysJS.CreateOrUpdateObjectStore(ctx, jetstream.ObjectStoreConfig{
				Bucket: "held-" + tk.String(),
			}); err != nil {
				t.Fatalf("create the held bucket: %v", err)
			}
			t.Run("runtime-keys", func(t *testing.T) {
				assertStreamMsgGetAllowed(t, dev, "runtime-keys", "held-"+tk.String())
			})

			// SKILLS: the shared skill store resolves on the tenant's
			// skills stream.
			skillsJS, err := jetstream.New(dev.Connect(t, testenv.SkillStoreUser))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := natsx.SkillBucket(ctx, skillsJS, tk, testKeysContext(ctx, t)); err != nil {
				t.Fatalf("create the skills bucket: %v", err)
			}
			t.Run(testenv.SkillStoreUser, func(t *testing.T) {
				assertStreamMsgGetAllowed(t, dev, testenv.SkillStoreUser, natsx.SkillBucketName(tk))
			})
		})
	}
}

func TestOnlyRuntimeWritesStagingClaims(t *testing.T) {
	for _, config := range []struct {
		name string
		env  *testenv.DevConfig
	}{{"dev", testenv.NATSDevConfig(t)}, {"lab", testenv.NATSLabConfig(t)}} {
		t.Run(config.name, func(t *testing.T) {
			for _, identity := range config.env.Users() {
				if identity == "runtime" {
					continue
				}
				t.Run(identity, func(t *testing.T) {
					subject := "$KV.workspace_staging.claim." + strings.Repeat("c", 64)
					assertPublishDenied(t, config.env, identity, subject)
				})
			}
		})
	}
}

func TestNodeCannotWriteAnotherNodesHeartbeat(t *testing.T) {
	for _, config := range []struct {
		name string
		env  *testenv.DevConfig
	}{{"dev", testenv.NATSDevConfig(t)}, {"lab", testenv.NATSLabConfig(t)}} {
		t.Run(config.name, func(t *testing.T) {
			assertPublishDenied(t, config.env, "node-a", "$KV.sandbox_nodes.b")
			assertPublishDenied(t, config.env, "node-a", "$KV.sandbox_nodes.dev-1")
		})
	}
}

// TestOnlyRuntimePublishesArchivedConfirmations pins the backstop archive
// confirmation's subject in both configs: no node may publish
// sandbox.node.*.*.archived — neither its own subject nor another node's —
// only the runtime may; and each node may subscribe only its own id, so a
// compromised node can neither forge a confirmation another node would
// trust nor swallow the one addressed to it.
func TestOnlyRuntimePublishesArchivedConfirmations(t *testing.T) {
	for _, config := range []struct {
		name string
		env  *testenv.DevConfig
	}{{"dev", testenv.NATSDevConfig(t)}, {"lab", testenv.NATSLabConfig(t)}} {
		t.Run(config.name, func(t *testing.T) {
			nodes := []struct{ id, identity string }{
				{"dev-1", "node-dev-1"}, {"a", "node-a"}, {"b", "node-b"},
			}
			for _, node := range nodes {
				assertPublishDenied(t, config.env, node.identity, proto.SubjArchived(node.id, "s1"))
				for _, other := range nodes {
					if other.id == node.id {
						continue
					}
					assertPublishDenied(t, config.env, node.identity, proto.SubjArchived(other.id, "s1"))
				}
			}

			// Only the runtime may publish the confirmation, and the node
			// that reported the expiry receives it on its own subject.
			own, err := config.env.Connect(t, "node-a").SubscribeSync(proto.SubjArchived("a", "s1"))
			if err != nil {
				t.Fatalf("node-a subscribing to its own archived subject: %v", err)
			}
			t.Cleanup(func() { _ = own.Unsubscribe() })
			runtime := config.env.Connect(t, "runtime")
			if err := runtime.Publish(proto.SubjArchived("a", "s1"), []byte("claim1")); err != nil {
				t.Fatal(err)
			}
			if err := runtime.FlushTimeout(2 * time.Second); err != nil || runtime.LastError() != nil {
				t.Fatalf("runtime publishing an archive confirmation: flush=%v last=%v", err, runtime.LastError())
			}
			if m, err := own.NextMsg(5 * time.Second); err != nil || string(m.Data) != "claim1" {
				t.Fatalf("node-a receiving the archive confirmation: msg=%v err=%v", m, err)
			}

			// Each node may subscribe only its own archived subject.
			for _, node := range nodes {
				nodeOwn, err := config.env.Connect(t, node.identity).SubscribeSync(proto.SubjArchived(node.id, "s2"))
				if err != nil {
					t.Fatalf("%s subscribing to its own archived subject: %v", node.identity, err)
				}
				t.Cleanup(func() { _ = nodeOwn.Unsubscribe() })
				assertSubscribeAllowed(t, nodeOwn)
				for _, other := range nodes {
					if other.id == node.id {
						continue
					}
					assertSubscribeDenied(t, config.env.Connect(t, node.identity), proto.SubjArchived(other.id, "s1"))
				}
				assertSubscribeDenied(t, config.env.Connect(t, node.identity), "sandbox.node.*.*.archived")
			}
		})
	}
}

func TestGatewayCanMaintainOnlyWorkspaceReferences(t *testing.T) {
	for _, config := range []struct {
		name string
		env  *testenv.DevConfig
	}{{"dev", testenv.NATSDevConfig(t)}, {"lab", testenv.NATSLabConfig(t)}} {
		t.Run(config.name, func(t *testing.T) {
			_, _ = config.env.Core(t)
			nc := config.env.Connect(t, "apigw")
			js, err := jetstream.New(nc)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			kv, err := js.KeyValue(ctx, natsx.KVWorkspaceStaging)
			if err != nil {
				t.Fatal(err)
			}
			reference := "reference." + strings.Repeat("a", 64)
			if _, err := kv.Put(ctx, reference, []byte(`{"sequence":1,"live":true}`)); err != nil {
				t.Fatalf("gateway could not maintain its own object reference: %v", err)
			}
			if _, err := kv.Get(ctx, reference); err != nil {
				t.Fatalf("gateway could not read its own reference for CAS: %v", err)
			}
			for _, kind := range []string{"usage", "finalize"} {
				key := kind + "." + strings.Repeat("b", 64)
				assertPublishDenied(t, config.env, "apigw", "$KV.workspace_staging."+key)
			}
			assertPublishDenied(t, config.env, "apigw", "$JS.API.CONSUMER.DURABLE.CREATE.KV_workspace_staging.steal")
		})
	}
}

// TestNodeCannotAnswerRuntimeInbox proves that a compromised node cannot
// impersonate a JetStream response or another reply addressed to the runtime.
func TestNodeCannotAnswerRuntimeInbox(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	for _, node := range []string{"node-dev-1", "node-a", "node-b"} {
		t.Run(node, func(t *testing.T) {
			assertPublishDenied(t, dev, node, "_INBOX.runtime.response")
		})
	}
}

// TestNodeCanAnswerRuntimeInboxOnlyAfterRequest retains a normal command ACK:
// allow_responses unlocks only the reply address of a request received by the
// node, without permitting an unsolicited runtime-inbox publish.
func TestNodeCanAnswerRuntimeInboxOnlyAfterRequest(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	node := dev.Connect(t, "node-a")
	sub, err := node.Subscribe("sandbox.node.a.s1.cmd", func(msg *nats.Msg) {
		_ = msg.Respond([]byte("accepted"))
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sub.Unsubscribe() }()
	if err := node.FlushTimeout(2 * time.Second); err != nil {
		t.Fatal(err)
	}

	runtime := dev.Connect(t, "runtime")
	msg, err := runtime.Request("sandbox.node.a.s1.cmd", []byte("command"), 2*time.Second)
	if err != nil {
		t.Fatalf("runtime command request: %v", err)
	}
	if string(msg.Data) != "accepted" {
		t.Fatalf("node reply = %q, want accepted", msg.Data)
	}
}

// TestBridgeAndGatewayPublishOnlyListed proves that neither public-facing
// identity can publish tenant data or sandbox commands outside its inventory.
func TestBridgeAndGatewayPublishOnlyListed(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	for _, identity := range []string{"bridge", "apigw"} {
		for _, subject := range []string{"sandbox.node.x.cmd", "$KV.threadkeys-x.k"} {
			t.Run(identity+"/"+subject, func(t *testing.T) {
				assertPublishDenied(t, dev, identity, subject)
			})
		}
	}
}

// TestBridgeCannotAckAnotherConsumer proves the bridge cannot acknowledge or
// terminate deliveries belonging to a different result consumer.
func TestBridgeCannotAckAnotherConsumer(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	assertPublishDenied(t, dev, "bridge", "$JS.ACK.SANDBOX_RESULTS.other.1.2.3.4.5")
}

// TestApigwCannotAdministerUnownedStaticStreams derives the fixed startup
// streams and closes configuration/destructive operations without denying the
// gateway's required owned dynamic buckets or read-only watchers.
func TestApigwCannotAdministerUnownedStaticStreams(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	_, js := dev.Core(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	identities := map[string]string{}
	for name := range js.StreamNames(ctx).Name() {
		if !strings.HasPrefix(name, "OBJ_") {
			identities[name] = "apigw"
		}
	}
	keysJS, err := jetstream.New(dev.Connect(t, "runtime-keys"))
	if err != nil {
		t.Fatal(err)
	}
	for name := range keysJS.StreamNames(ctx).Name() {
		if !strings.HasPrefix(name, "OBJ_") {
			identities[name] = "gateway-keys"
		}
	}
	streams := make([]string, 0, len(identities))
	for name := range identities {
		streams = append(streams, name)
	}
	sort.Strings(streams)
	if len(streams) < 10 {
		t.Fatalf("derived only %d fixed streams", len(streams))
	}
	for _, stream := range streams {
		for _, api := range []string{"CREATE", "UPDATE", "PURGE"} {
			t.Run(stream+"/"+api, func(t *testing.T) {
				assertPublishDenied(t, dev, identities[stream], "$JS.API.STREAM."+api+"."+stream)
			})
		}
	}
}

// TestNodeResponsePermissionIsBounded pins both the parsed one-reply bound and
// its enforcement. Receiving a request unlocks its reply subject only.
func TestNodeResponsePermissionIsBounded(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	t.Run("configured response bound", func(t *testing.T) {
		for _, username := range []string{"node-dev-1", "node-a", "node-b"} {
			found := false
			for _, user := range dev.Options.Users {
				if user.Username != username {
					continue
				}
				found = true
				if user.Permissions == nil || user.Permissions.Response == nil {
					t.Fatalf("%s has no response permission", username)
				}
				response := user.Permissions.Response
				if response.MaxMsgs != 1 || response.Expires != time.Minute {
					t.Fatalf("%s response permission = max %d, expiry %s; want one reply for one minute", username, response.MaxMsgs, response.Expires)
				}
			}
			if !found {
				t.Fatalf("%s missing from dev config", username)
			}
		}
	})

	t.Run("second response is denied", func(t *testing.T) {
		node := dev.Connect(t, "node-a")
		sub, err := node.Subscribe("sandbox.node.a.s1.cmd", func(msg *nats.Msg) {
			_ = msg.Respond([]byte("first"))
			_ = msg.Respond([]byte("second"))
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sub.Unsubscribe() }()
		runtime := dev.Connect(t, "runtime")
		msg, err := runtime.Request("sandbox.node.a.s1.cmd", []byte("command"), 2*time.Second)
		if err != nil {
			t.Fatalf("runtime request: %v", err)
		}
		if string(msg.Data) != "first" {
			t.Fatalf("first response = %q, want first", msg.Data)
		}
		if err := node.FlushTimeout(2 * time.Second); err != nil {
			t.Fatal(err)
		}
		if !isPermissionViolation(node.LastError()) {
			t.Fatalf("second response error = %v, want permission violation", node.LastError())
		}
	})

	t.Run("request does not unlock another reply subject", func(t *testing.T) {
		node := dev.Connect(t, "node-a")
		received := make(chan struct{})
		release := make(chan struct{})
		sub, err := node.Subscribe("sandbox.node.a.s2.cmd", func(msg *nats.Msg) {
			close(received)
			<-release
			_ = msg.Respond([]byte("accepted"))
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sub.Unsubscribe() }()
		if err := node.FlushTimeout(2 * time.Second); err != nil {
			t.Fatal(err)
		}

		runtime := dev.Connect(t, "runtime")
		reply := runtime.NewRespInbox()
		responses, err := runtime.SubscribeSync(reply)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = responses.Unsubscribe() }()
		if err := runtime.PublishRequest("sandbox.node.a.s2.cmd", reply, []byte("command")); err != nil {
			t.Fatal(err)
		}
		if err := runtime.FlushTimeout(2 * time.Second); err != nil {
			t.Fatal(err)
		}
		select {
		case <-received:
		case <-time.After(2 * time.Second):
			t.Fatal("node did not receive request")
		}

		if err := node.Publish("_INBOX.apigw.unrelated", []byte("spoof")); err != nil {
			t.Fatal(err)
		}
		if err := node.FlushTimeout(2 * time.Second); err != nil {
			t.Fatal(err)
		}
		if !isPermissionViolation(node.LastError()) {
			close(release)
			t.Fatalf("unrelated reply error = %v, want permission violation", node.LastError())
		}
		close(release)
		msg, err := responses.NextMsg(2 * time.Second)
		if err != nil {
			t.Fatalf("valid response after unrelated denial: %v", err)
		}
		if string(msg.Data) != "accepted" {
			t.Fatalf("valid response = %q, want accepted", msg.Data)
		}
	})
}

// TestBridgeCanConsumeAndPublish retains the bridge's complete NATS workflow
// after removing its broad publish and subscribe permissions.
func TestBridgeCanConsumeAndPublish(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	_, coreJS := dev.Core(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	node := dev.Connect(t, "node-a")
	if err := node.Publish("sandbox.results.a.s1", []byte("result")); err != nil {
		t.Fatal(err)
	}
	if err := node.FlushTimeout(2 * time.Second); err != nil {
		t.Fatal(err)
	}

	nc := dev.Connect(t, "bridge")
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	consumer, err := js.CreateOrUpdateConsumer(ctx, natsx.StreamSandboxResults, jetstream.ConsumerConfig{
		Durable:       "bridge",
		AckPolicy:     jetstream.AckExplicitPolicy,
		DeliverPolicy: jetstream.DeliverAllPolicy,
	})
	if err != nil {
		t.Fatalf("create or update bridge consumer: %v", err)
	}
	batch, err := consumer.Fetch(1, jetstream.FetchMaxWait(2*time.Second))
	if err != nil {
		t.Fatalf("fetch sandbox result: %v", err)
	}
	fetched := 0
	for msg := range batch.Messages() {
		fetched++
		if err := msg.Ack(); err != nil {
			t.Fatalf("ack sandbox result: %v", err)
		}
	}
	if fetched != 1 {
		t.Fatalf("fetched %d sandbox results, want 1", fetched)
	}
	if err := batch.Error(); err != nil {
		t.Fatalf("consume sandbox result: %v", err)
	}

	if _, err := js.Publish(ctx, "run.r1.events", []byte("event")); err != nil {
		t.Fatalf("publish run event: %v", err)
	}
	if _, err := coreJS.Stream(ctx, natsx.StreamRunEvents); err != nil {
		t.Fatalf("run event stream: %v", err)
	}
	output, err := nc.SubscribeSync("sandbox.node.*.*.out")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = output.Unsubscribe() }()
	assertSubscribeAllowed(t, output)
	if err := nc.LastError(); err != nil {
		t.Fatalf("bridge NATS workflow: %v", err)
	}
}

// TestNodeCannotPurgeOrReadControlStreams derives its coverage from the real
// startup topology instead of a fixed list. The only two non-object streams a
// node uses are its work queue and heartbeat bucket, each with narrow API
// exceptions; every object store remains outside this control-stream guard.
func TestNodeCannotPurgeOrReadControlStreams(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	_, js := dev.Core(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tenantKey := tenancy.KeyFor("https://issuer.test", "t1")
	if _, err := natsx.WorkspaceBucket(ctx, js, tenantKey, testKeys(t)); err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	threadKeys := "threadkeys-" + tenantKey.String()
	if _, err := js.CreateKeyValue(ctx, jetstream.KeyValueConfig{Bucket: threadKeys}); err != nil {
		t.Fatalf("create thread-key bucket: %v", err)
	}

	// A node cannot reach thread keys over Core NATS either. The JetStream API
	// wildcard gap for dynamically named non-workspace streams is deliberately
	// documented in the permissions runbook rather than hidden by a prefix rule
	// that NATS cannot enforce.
	assertPublishDenied(t, dev, "node-a", "$KV."+threadKeys+".at_1")
	assertSubscribeDenied(t, dev.Connect(t, "node-a"), "$KV."+threadKeys+".>")

	keysJS, err := jetstream.New(dev.Connect(t, "runtime-keys"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for name := range js.StreamNames(ctx).Name() {
		if strings.HasPrefix(name, "OBJ_") || strings.HasPrefix(name, "KV_threadkeys-") {
			// OBJ_* keeps nodes' workspace permissions working. Dynamic
			// thread-key streams are the unavoidable residual gap described
			// above; prefix token rules cannot select them in NATS.
			continue
		}
		names = append(names, name)
	}
	for name := range keysJS.StreamNames(ctx).Name() {
		if !strings.HasPrefix(name, "OBJ_") && !strings.HasPrefix(name, "KV_threadkeys-") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) < 10 {
		t.Fatalf("derived only %d non-object streams; startup topology is incomplete", len(names))
	}

	for _, stream := range names {
		for _, api := range []string{"STREAM.INFO.", "STREAM.MSG.GET.", "DIRECT.GET.", "CONSUMER.CREATE.", "STREAM.PURGE.", "STREAM.DELETE.", "CONSUMER.DELETE."} {
			if stream == "KV_"+natsx.KVSandboxNodes && api == "STREAM.INFO." {
				continue
			}
			subject := "$JS.API." + api + stream
			if api == "CONSUMER.CREATE." || api == "CONSUMER.DELETE." {
				subject += ".node-a"
			}
			t.Run(stream+"/"+api, func(t *testing.T) {
				assertPublishDenied(t, dev, "node-a", subject)
			})
		}
	}
}

// TestArtctlCanMaintainRegistries retains the two NATS-backed artctl
// workflows: issuer maintenance and tool-provider maintenance.
func TestArtctlCanMaintainRegistries(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	_, _ = dev.Core(t)
	js := dev.Route(t, "artctl", "artctl-keys")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := natsx.EnsureIssuersBucket(ctx, js, 1); err != nil {
		t.Fatalf("ensure issuers: %v", err)
	}

	for _, bucket := range []string{natsx.KVIssuers, natsx.KVToolProviders} {
		kv, err := js.KeyValue(ctx, bucket)
		if err != nil {
			t.Fatalf("open %s: %v", bucket, err)
		}
		if _, err := kv.Put(ctx, "probe", []byte(bucket)); err != nil {
			t.Fatalf("write %s: %v", bucket, err)
		}
		entry, err := kv.Get(ctx, "probe")
		if err != nil || string(entry.Value()) != bucket {
			t.Fatalf("read %s: %v", bucket, err)
		}
		watchCtx, stopWatch := context.WithTimeout(ctx, 5*time.Second)
		watch, err := kv.WatchAll(watchCtx)
		if err != nil {
			stopWatch()
			t.Fatalf("watch %s: %v", bucket, err)
		}
		select {
		case update := <-watch.Updates():
			if update == nil || update.Key() != "probe" {
				stopWatch()
				t.Fatalf("watch %s returned the wrong update", bucket)
			}
		case <-watchCtx.Done():
			stopWatch()
			t.Fatalf("watch %s did not load its initial entry", bucket)
		}
		if err := watch.Stop(); err != nil {
			stopWatch()
			t.Fatalf("stop watch %s: %v", bucket, err)
		}
		stopWatch()
	}
}

// TestGatewayctlCanWatchControls proves the watcher starts and reads both of
// its buckets with only gatewayctl's two-stream allow-list.
func TestGatewayctlCanWatchControls(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	_, _ = dev.Core(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	gatewayJS, err := jetstream.New(dev.Connect(t, "gateway-keys"))
	if err != nil {
		t.Fatal(err)
	}
	kv, err := gatewayJS.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatal(err)
	}
	key, err := controls.Key(controls.KindTool, "fx_convert", tenancy.Key{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kv.Put(ctx, key, []byte(`{"state":"stopped","reason":"probe","by":"op"}`)); err != nil {
		t.Fatal(err)
	}

	gatewayctlJS, err := jetstream.New(dev.Connect(t, "gatewayctl-keys"))
	if err != nil {
		t.Fatal(err)
	}
	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	watcher, err := controls.NewWatcher(watchCtx, gatewayctlJS)
	if err != nil {
		t.Fatalf("start gatewayctl watcher: %v", err)
	}
	select {
	case <-watcher.Ready():
	case <-ctx.Done():
		t.Fatal("gatewayctl watcher did not become ready")
	}
	if _, ok := watcher.Snapshot().Stopped(controls.KindTool, "fx_convert", tenancy.Key{}, time.Now()); !ok {
		t.Fatal("gatewayctl watcher did not read controls")
	}
}

// TestEveryIdentityDeniedOnUnlistedStream creates resources only after server
// startup so no static resource declaration can accidentally grant access.
// The runtime owns the fixture; runtime-skills is isolated by its account.
func TestEveryIdentityDeniedOnUnlistedStream(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	_, js := dev.Core(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	streams := []struct {
		name    string
		subject string
	}{
		{name: "FUTURE_X", subject: "future.x"},
		{name: "KV_future", subject: "$KV.future.>"},
	}
	for _, stream := range streams {
		if _, err := js.CreateStream(ctx, jetstream.StreamConfig{
			Name: stream.name, Subjects: []string{stream.subject},
		}); err != nil {
			t.Fatalf("create future stream %s: %v", stream.name, err)
		}
	}

	for _, identity := range dev.Users() {
		if identity == "runtime" {
			continue
		}
		if strings.HasSuffix(identity, "-keys") || identity == "keys-reset" || identity == "skills-reset" {
			t.Run(identity, func(t *testing.T) {
				nc := dev.Connect(t, identity)
				for _, stream := range streams {
					assertCrossAccountRequestRefused(t, nc, "$JS.API.STREAM.INFO."+stream.name)
				}
			})
			continue
		}
		if identity == testenv.SkillStoreUser {
			t.Run(identity, func(t *testing.T) {
				skillsJS, err := jetstream.New(dev.Connect(t, identity))
				if err != nil {
					t.Fatal(err)
				}
				for _, stream := range streams {
					if _, err := skillsJS.Stream(ctx, stream.name); !errors.Is(err, jetstream.ErrStreamNotFound) {
						t.Fatalf("runtime-skills sees CORE stream %s: %v", stream.name, err)
					}
				}
			})
			continue
		}
		t.Run(identity, func(t *testing.T) {
			// apigw and nodes must retain whole-token wildcards for tenant
			// workspaces. Their unavoidable INFO/PURGE/DIRECT/CONSUMER gap is
			// documented in the runbook; every other operation must be denied.
			dynamicObjects := identity == "apigw" || strings.HasPrefix(identity, "node-")
			for _, stream := range streams {
				for _, api := range []string{"STREAM.INFO.", "STREAM.PURGE.", "STREAM.MSG.GET.", "DIRECT.GET.", "CONSUMER.CREATE.", "CONSUMER.DELETE.", "STREAM.DELETE."} {
					// Dev-only admins deliberately delete development fixtures too;
					// their exact list/delete-only grants are pinned separately.
					if (identity == testenv.SkillStoreAdminUser || identity == "core-reset" || identity == "skills-reset") && api == "STREAM.DELETE." {
						continue
					}
					if dynamicObjects && api != "STREAM.DELETE." && (identity != "apigw" || api != "STREAM.MSG.GET.") {
						continue
					}
					subject := "$JS.API." + api + stream.name
					if api == "CONSUMER.CREATE." || api == "CONSUMER.DELETE." {
						subject += "." + identity
					}
					t.Run(stream.name+"/"+api, func(t *testing.T) {
						assertPublishDenied(t, dev, identity, subject)
					})

				}
				if !dynamicObjects {
					t.Run(stream.name+"/DIRECT.GET.filtered", func(t *testing.T) {
						assertPublishDenied(t, dev, identity, "$JS.API.DIRECT.GET."+stream.name+".future.x")
					})
				}
			}
		})
	}
}
