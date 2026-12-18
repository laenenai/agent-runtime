package natsx_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/toolgw"
)

// TestToolgwNATSPermissions runs the real dev nats.conf: toolgw may read and
// watch the issuer registry, controls and tool_providers buckets, and cannot
// write any bucket directly or through the JetStream API.
func TestToolgwNATSPermissions(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	dev.Core(t)

	t.Run("reads and watches allowed buckets", func(t *testing.T) {
		nc := dev.Connect(t, "toolgw")
		js, err := jetstream.New(nc)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		for _, bucket := range []string{natsx.KVIssuers, natsx.KVControls, natsx.KVToolProviders} {
			kv, err := js.KeyValue(ctx, bucket)
			if err != nil {
				t.Fatalf("toolgw open %s: %v", bucket, err)
			}
			if _, err := kv.Keys(ctx); err != nil && !errors.Is(err, jetstream.ErrNoKeysFound) {
				t.Fatalf("toolgw list %s: %v", bucket, err)
			}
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

		for _, subject := range []string{"$KV.issuers.>", "$KV.controls.>", "$KV.tool_providers.>"} {
			sub, err := nc.SubscribeSync(subject)
			if err != nil {
				t.Fatalf("toolgw subscribe %s: %v", subject, err)
			}
			assertSubscribeAllowed(t, sub)
			_ = sub.Unsubscribe()
		}
		assertSubscribeDenied(t, dev.Connect(t, "toolgw"), "$KV.model_catalog.>")
	})

	t.Run("cannot write any bucket", func(t *testing.T) {
		for _, bucket := range []string{
			natsx.KVSandboxNodes,
			natsx.KVControls,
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
}
