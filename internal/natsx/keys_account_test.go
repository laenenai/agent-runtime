package natsx_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/cmdjournal"
	"github.com/laenenai/agent-runtime/internal/heldstate"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/opsgauges"
	"github.com/laenenai/agent-runtime/internal/runkeys"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

func TestRouteAccountsConnIsKeys(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	coreNC := dev.Connect(t, "runtime")
	core, err := jetstream.New(coreNC)
	if err != nil {
		t.Fatal(err)
	}
	keysNC := dev.Connect(t, "runtime-keys")
	keys, err := jetstream.New(keysNC)
	if err != nil {
		t.Fatal(err)
	}
	router := natsx.RouteAccounts(core, keys)
	if got := natsx.ConnForBucket(router, natsx.KVIssuers); got != keysNC {
		t.Fatal("authority bucket does not select the KEYS connection")
	}
	if got := natsx.ConnForBucket(router, natsx.KVToolProviders); got != coreNC {
		t.Fatal("CORE provider bucket does not select the CORE connection")
	}
}

// TestKeysAccountDeniesNodesAndBridge proves that moving authority state out of
// CORE closes the old whole-token API wildcard gap. A CORE grant alone cannot
// reach a stream in another account; the import allowlist below is the second
// half of this guard and fails if anyone bridges that boundary.
func TestKeysAccountDeniesNodesAndBridge(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	keysJS, err := jetstream.New(dev.Connect(t, "runtime-keys"))
	if err != nil {
		t.Fatal(err)
	}
	coreJS, err := jetstream.New(dev.Connect(t, "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	if err := natsx.EnsureStreams(ctx, natsx.RouteAccounts(coreJS, keysJS), 1); err != nil {
		t.Fatalf("ensure split streams: %v", err)
	}
	ensureAuthorityBuckets(ctx, t, keysJS)

	var streams []string
	for name := range keysJS.StreamNames(ctx).Name() {
		streams = append(streams, name)
	}
	if len(streams) < 15 {
		t.Fatalf("derived only %d KEYS streams; inventory is incomplete", len(streams))
	}
	for _, identity := range []string{"node-dev-1", "node-a", "node-b", "bridge"} {
		t.Run(identity, func(t *testing.T) {
			nc := dev.Connect(t, identity)
			for _, stream := range streams {
				for _, api := range []string{"STREAM.INFO.", "DIRECT.GET.", "STREAM.MSG.GET.", "STREAM.PURGE.", "CONSUMER.CREATE.", "STREAM.DELETE.", "CONSUMER.DELETE."} {
					subject := "$JS.API." + api + stream
					if strings.HasPrefix(api, "CONSUMER.") {
						subject += "." + identity
					}
					t.Run(stream+"/"+api, func(t *testing.T) {
						if dynamicKeyStream(stream) {
							assertCrossAccountRequestRefused(t, nc, subject)
							return
						}
						assertPublishDenied(t, dev, identity, subject)
					})
				}
			}
		})
	}
}

func dynamicKeyStream(stream string) bool {
	return strings.HasPrefix(stream, "KV_threadkeys-") || strings.HasPrefix(stream, "KV_heldclaim-") || strings.HasPrefix(stream, "OBJ_held-")
}

func assertCrossAccountRequestRefused(t *testing.T, nc interface {
	Request(string, []byte, time.Duration) (*nats.Msg, error)
}, subject string,
) {
	t.Helper()
	msg, err := nc.Request(subject, []byte(`{}`), 250*time.Millisecond)
	if err != nil {
		return
	}
	if !strings.Contains(string(msg.Data), `"error"`) {
		t.Fatalf("request %s succeeded: %s", subject, msg.Data)
	}
}

// TestKeysImportsAreExactlyTheApprovedSet is deliberately fail-closed for any
// new import or export. The approved set is empty. Granting a node one KEYS
// read therefore requires both a permission edit and an import edit: the former
// is caught above on statically denied APIs, and the latter is caught here.
func TestKeysImportsAreExactlyTheApprovedSet(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	accounts := make(map[string]bool)
	for _, account := range dev.Options.Accounts {
		accounts[account.Name] = true
	}
	for _, name := range []string{"CORE", "KEYS", "SKILLS"} {
		if !accounts[name] {
			t.Errorf("account %s is absent", name)
		}
	}
	imports, err := testenv.AccountTransfers()
	if err != nil {
		t.Fatal(err)
	}
	if len(imports) != 0 {
		t.Fatalf("unapproved account imports/exports: %s", strings.Join(imports, ", "))
	}
}

func ensureAuthorityBuckets(ctx context.Context, t *testing.T, js jetstream.JetStream) {
	t.Helper()
	if _, err := runrecord.Open(ctx, js); err != nil {
		t.Fatal(err)
	}
	if _, err := approvalstate.Open(ctx, js); err != nil {
		t.Fatal(err)
	}
	if _, err := authn.NewNATSReplayCache(ctx, js, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := callerauth.OpenReplay(ctx, js); err != nil {
		t.Fatal(err)
	}
	if _, err := cmdjournal.Open(ctx, js, testKeysContext(ctx, t), cmdjournal.Config{}); err != nil {
		t.Fatal(err)
	}
	if _, err := opsgauges.OpenLeases(ctx, js); err != nil {
		t.Fatal(err)
	}
	tk := tenancy.KeyFor("https://issuer.test", "t1")
	keys, err := runkeys.Open(ctx, js, testKeysContext(ctx, t), tk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := heldstate.Open(ctx, js, keys, tk); err != nil {
		t.Fatal(err)
	}
}

func TestRouteAccountsUsesKeysForEveryAuthorityBucket(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	core, err := jetstream.New(dev.Connect(t, "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := jetstream.New(dev.Connect(t, "runtime-keys"))
	if err != nil {
		t.Fatal(err)
	}
	router := natsx.RouteAccounts(core, keys)
	if err := natsx.EnsureStreams(ctx, router, 1); err != nil {
		t.Fatal(err)
	}
	ensureAuthorityBuckets(ctx, t, router)
	for _, bucket := range []string{
		natsx.KVControls, natsx.KVAppCancels, natsx.KVThreadEnds, natsx.KVIssuers,
		runrecord.BucketRuns, runrecord.BucketRunsLive,
		approvalstate.BucketApprovals, approvalstate.BucketApprovalsLive,
		authn.ReplayBucket, callerauth.BucketReplay, cmdjournal.Bucket, opsgauges.BucketLeases,
		"threadkeys-" + tenancy.KeyFor("https://issuer.test", "t1").String(),
		"heldclaim-" + tenancy.KeyFor("https://issuer.test", "t1").String(),
	} {
		t.Run(bucket, func(t *testing.T) {
			if _, err := router.KeyValue(ctx, bucket); err != nil {
				t.Fatalf("routed KeyValue: %v", err)
			}
			if _, err := core.KeyValue(ctx, bucket); !errors.Is(err, jetstream.ErrBucketNotFound) {
				t.Fatalf("CORE KeyValue = %v, want bucket not found", err)
			}
			if _, err := keys.KeyValue(ctx, bucket); err != nil {
				t.Fatalf("KEYS KeyValue: %v", err)
			}
		})
	}
	for _, test := range []struct {
		bucket string
		core   bool
	}{
		{bucket: "held-" + tenancy.KeyFor("https://issuer.test", "t1").String()},
		{bucket: "ws-" + tenancy.KeyFor("https://issuer.test", "t1").String(), core: true},
	} {
		t.Run(fmt.Sprintf("object %s", test.bucket), func(t *testing.T) {
			if _, err := router.CreateOrUpdateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: test.bucket}); err != nil {
				t.Fatal(err)
			}
			visible, hidden := keys, core
			if test.core {
				visible, hidden = core, keys
			}
			if _, err := visible.ObjectStore(ctx, test.bucket); err != nil {
				t.Fatalf("object bucket in wrong account: %v", err)
			}
			if _, err := hidden.ObjectStore(ctx, test.bucket); !errors.Is(err, jetstream.ErrBucketNotFound) {
				t.Fatalf("object bucket visible outside owner: %v", err)
			}
		})
	}
}
