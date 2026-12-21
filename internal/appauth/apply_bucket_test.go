package appauth_test

import (
	"context"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/appauth"
)

// TestApplyIssuersCreatesTheBucket proves artctl issuers apply works on a
// JetStream with no issuers bucket yet, so the registry can be applied before
// the runtime starts (the runtime refuses to start with an empty one).
func TestApplyIssuersCreatesTheBucket(t *testing.T) {
	srv, err := server.NewServer(&server.Options{Host: "127.0.0.1", Port: -1, JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	if !srv.ReadyForConnections(10 * time.Second) {
		t.Fatal("nats not ready")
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
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	desired, err := appauth.LoadIssuers(filepath.Join("..", "..", "deploy", "dev", "issuers.yaml"), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := appauth.ApplyIssuers(ctx, js, desired, false, io.Discard); err != nil {
		t.Fatalf("ApplyIssuers on a fresh JetStream: %v", err)
	}
	reg, err := appauth.LoadIssuersFromKV(ctx, js, false)
	if err != nil {
		t.Fatalf("LoadIssuersFromKV: %v", err)
	}
	if len(reg.Issuers()) != 1 {
		t.Fatalf("issuers = %d, want 1", len(reg.Issuers()))
	}
}
