package natsx_test

import (
	"context"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/toolgw"
)

// TestToolgwNATSPermissions runs the real dev nats.conf: toolgw may read and
// watch the issuer registry, controls and tool_providers buckets only, and
// cannot write any bucket, delete a consumer on another stream, create or
// delete a stream, or read another bucket.
func TestToolgwNATSPermissions(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	_, coreJS := dev.Core(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Seed one value in each allowed bucket with the identity that owns it.
	artctlJS := dev.Route(t, "artctl", "artctl-keys")
	issuersKV, err := artctlJS.KeyValue(ctx, natsx.KVIssuers)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuersKV.Put(ctx, "probe", []byte("issuer-probe")); err != nil {
		t.Fatalf("seed issuers: %v", err)
	}
	apigwJS, err := jetstream.New(dev.Connect(t, "gateway-keys"))
	if err != nil {
		t.Fatal(err)
	}
	controlsKV, err := apigwJS.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := controlsKV.Put(ctx, "tool.probe", []byte("controls-probe")); err != nil {
		t.Fatalf("seed controls: %v", err)
	}
	runtimeJS, err := jetstream.New(dev.Connect(t, "runtime-keys"))
	if err != nil {
		t.Fatal(err)
	}
	cancelsKV, err := runtimeJS.KeyValue(ctx, natsx.KVAppCancels)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cancelsKV.Put(ctx, "appcancel.probe", []byte("cancels-probe")); err != nil {
		t.Fatalf("seed app_cancels: %v", err)
	}
	providersKV, err := artctlJS.KeyValue(ctx, natsx.KVToolProviders)
	if err != nil {
		t.Fatal(err)
	}
	record, err := toolgw.EncodeProviderRecord(toolgw.Provider{
		Name:       "probe",
		Endpoint:   "https://probe.example/mcp",
		Auth:       toolgw.Auth{Mode: toolgw.AuthNone},
		Generation: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := providersKV.Put(ctx, "probe", record); err != nil {
		t.Fatalf("seed tool_providers: %v", err)
	}

	// A dedicated consumer on a non-KV test stream, owned by the core identity.
	const probeStream = "TOOLGW_PERM_TEST"
	if _, err := coreJS.CreateStream(ctx, jetstream.StreamConfig{
		Name:     probeStream,
		Subjects: []string{"toolgw.perms.test"},
	}); err != nil {
		t.Fatalf("create non-KV stream: %v", err)
	}
	if _, err := coreJS.CreateConsumer(ctx, probeStream, jetstream.ConsumerConfig{
		Durable:   "toolgw-delete-probe",
		AckPolicy: jetstream.AckExplicitPolicy,
	}); err != nil {
		t.Fatalf("create non-KV consumer: %v", err)
	}

	t.Run("reads and watches allowed buckets", func(t *testing.T) {
		nc := dev.Connect(t, "toolgw")
		js := dev.Route(t, "toolgw", "toolgw-keys")

		want := map[string]struct {
			key   string
			value string
		}{
			natsx.KVIssuers:       {"probe", "issuer-probe"},
			natsx.KVControls:      {"tool.probe", "controls-probe"},
			natsx.KVAppCancels:    {"appcancel.probe", "cancels-probe"},
			natsx.KVToolProviders: {"probe", string(record)},
		}
		for bucket, seed := range want {
			kv, err := js.KeyValue(ctx, bucket)
			if err != nil {
				t.Fatalf("toolgw open %s: %v", bucket, err)
			}
			entry, err := kv.Get(ctx, seed.key)
			if err != nil {
				t.Fatalf("toolgw get %s/%s: %v", bucket, seed.key, err)
			}
			if string(entry.Value()) != seed.value {
				t.Fatalf("toolgw get %s/%s = %q, want %q", bucket, seed.key, entry.Value(), seed.value)
			}
			watchCtx, stopWatch := context.WithTimeout(ctx, 5*time.Second)
			w, err := kv.WatchAll(watchCtx)
			if err != nil {
				stopWatch()
				t.Fatalf("toolgw watch %s: %v", bucket, err)
			}
			seen := false
			for !seen {
				select {
				case e, ok := <-w.Updates():
					if !ok {
						stopWatch()
						t.Fatalf("toolgw watch %s closed before an entry", bucket)
					}
					if e != nil && e.Key() == seed.key {
						seen = true
					}
				case <-watchCtx.Done():
					stopWatch()
					t.Fatalf("toolgw watch %s: no entry", bucket)
				}
			}
			_ = w.Stop()
			stopWatch()
		}

		watchCtx, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		ps, err := toolgw.WatchProviders(watchCtx, js, nil)
		if err != nil {
			t.Fatalf("toolgw watch providers: %v", err)
		}
		select {
		case <-ps.Ready():
		case <-watchCtx.Done():
			t.Fatal("providers watch not ready")
		}
		if _, ok := ps.Get("probe"); !ok {
			t.Fatal("providers watch did not load the seeded provider")
		}

		keysNC := dev.Connect(t, "toolgw-keys")
		for _, subject := range []string{"$KV.issuers.>", "$KV.controls.>", "$KV.app_cancels.>", "$KV.tool_providers.>"} {
			target := keysNC
			if subject == "$KV.tool_providers.>" {
				target = nc
			}
			sub, err := target.SubscribeSync(subject)
			if err != nil {
				t.Fatalf("toolgw subscribe %s: %v", subject, err)
			}
			assertSubscribeAllowed(t, sub)
			_ = sub.Unsubscribe()
		}
		toolgwNC := dev.Connect(t, "toolgw")
		assertSubscribeDenied(t, toolgwNC, "$KV.model_catalog.>")
		assertSubscribeDenied(t, toolgwNC, "$KV.threadends.>")
	})

	t.Run("cannot write any bucket", func(t *testing.T) {
		for _, bucket := range []string{
			natsx.KVSandboxNodes,
			natsx.KVControls,
			natsx.KVAppCancels,
			natsx.KVIssuers,
			natsx.KVModelCatalog,
			natsx.KVWatchLeases,
			natsx.KVToolProviders,
		} {
			assertPublishDenied(t, dev, "toolgw", "$KV."+bucket+".toolgw-probe")
		}
		for _, subject := range []string{
			"$JS.API.STREAM.CREATE.KV_tool_providers",
			"$JS.API.STREAM.UPDATE.KV_tool_providers",
			"$JS.API.STREAM.DELETE.KV_tool_providers",
			"$JS.API.STREAM.PURGE.KV_tool_providers",
			"$JS.API.STREAM.MSG.PUBLISH.KV_tool_providers",
			"$JS.API.STREAM.MSG.DELETE.KV_tool_providers",
		} {
			assertPublishDenied(t, dev, "toolgw", subject)
		}
	})

	t.Run("cannot delete a non-KV consumer", func(t *testing.T) {
		assertPublishDenied(t, dev, "toolgw", "$JS.API.CONSUMER.DELETE."+probeStream+".toolgw-delete-probe")
		assertPublishDenied(t, dev, "toolgw", "$JS.API.CONSUMER.DELETE.SANDBOX_SESSIONS."+natsx.SandboxConsumer)
		if _, err := coreJS.Consumer(ctx, probeStream, "toolgw-delete-probe"); err != nil {
			t.Fatalf("toolgw deleted the non-KV consumer: %v", err)
		}
		if _, err := coreJS.Consumer(ctx, natsx.StreamSandboxSessions, natsx.SandboxConsumer); err != nil {
			t.Fatalf("toolgw deleted the shared sandbox consumer: %v", err)
		}
	})

	t.Run("cannot create or delete streams", func(t *testing.T) {
		for _, subject := range []string{
			"$JS.API.STREAM.CREATE.TOOLGW_PROBE",
			"$JS.API.STREAM.DELETE.RUN_EVENTS",
			"$JS.API.STREAM.DELETE.SANDBOX_SESSIONS",
			"$JS.API.STREAM.UPDATE.RUN_EVENTS",
		} {
			assertPublishDenied(t, dev, "toolgw", subject)
		}
		if _, err := coreJS.Stream(ctx, natsx.StreamRunEvents); err != nil {
			t.Fatalf("toolgw deleted RUN_EVENTS: %v", err)
		}
	})

	t.Run("cannot read another bucket", func(t *testing.T) {
		for _, subject := range []string{
			"$JS.API.STREAM.INFO.KV_model_catalog",
			"$JS.API.STREAM.MSG.GET.KV_model_catalog",
			"$JS.API.DIRECT.GET.KV_model_catalog.$KV.model_catalog.probe",
			"$JS.API.CONSUMER.CREATE.KV_model_catalog.toolgw.$KV.model_catalog.>",
			"$JS.API.STREAM.INFO.KV_threadends",
		} {
			assertPublishDenied(t, dev, "toolgw", subject)
		}
	})
}
