package natsx_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestNodeWriteOnceWorkspacePermissions proves a compromised node can append
// chunks but cannot make an object visible or erase its chunks/metadata.
func TestNodeWriteOnceWorkspacePermissions(t *testing.T) {
	for _, config := range []struct {
		name string
		dev  func(*testing.T) *testenv.DevConfig
	}{{"dev", testenv.NATSDevConfig}, {"lab", testenv.NATSLabConfig}} {
		t.Run(config.name, func(t *testing.T) {
			dev := config.dev(t)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			_, runtimeJS := dev.Core(t)
			tk := tenancy.KeyFor("https://issuer.test", "t1")
			if _, err := natsx.WorkspaceBucket(ctx, runtimeJS, tk, testKeysContext(ctx, t)); err != nil {
				t.Fatal(err)
			}
			nodeJS, err := jetstream.New(dev.Connect(t, "node-a"))
			if err != nil {
				t.Fatal(err)
			}
			store, err := nodeJS.ObjectStore(ctx, "ws-"+tk.String())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.GetInfo(ctx, "anything"); !errors.Is(err, jetstream.ErrObjectNotFound) {
				t.Fatalf("unexpected initial object: %v", err)
			}

			for _, subject := range []string{
				"$O.ws-" + tk.String() + ".C.anything",
				"$O.ws-" + tk.String() + ".M.anything",
				"$JS.API.STREAM.PURGE.OBJ_ws-" + tk.String(),
				"$JS.API.STREAM.PURGE.OBJ_stage-" + tk.String(),
				"$JS.API.STREAM.MSG.DELETE.OBJ_ws-" + tk.String(),
				"$JS.API.STREAM.MSG.DELETE.OBJ_stage-" + tk.String(),
				"$JS.API.CONSUMER.DELETE.OBJ_ws-" + tk.String() + ".node-a",
				"$JS.API.CONSUMER.DELETE.OBJ_stage-" + tk.String() + ".node-a",
			} {
				t.Run(subject, func(t *testing.T) {
					assertPublishDenied(t, dev, "node-a", subject)
				})
			}
		})
	}
}
