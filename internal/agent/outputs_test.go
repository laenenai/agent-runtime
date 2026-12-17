package agent

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/agex"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/outputgrant"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestAuditRecordsOutputEncryption proves the audit record says whether the
// run's exports were encrypted, the flag the design adds for an opt-out.
func TestAuditRecordsOutputEncryption(t *testing.T) {
	t.Parallel()
	up := outputgrant.NewUploader(outputgrant.Config{RequireEncryption: true})
	identity, err := agex.Generate()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	grant := &outputgrant.Grant{
		URL:       "https://s3.example/app",
		Fields:    map[string]string{"key": "dev/t/r/${filename}"},
		MaxBytes:  1,
		Expires:   time.Now().Add(time.Minute),
		Recipient: agex.Recipient(identity),
	}
	encrypted := (&durableRun{tenant: "t1", outputGrant: grant, outputs: up}).auditRecord("finished", time.Now())
	if !encrypted.OutputsEncrypted {
		t.Error("outputs_encrypted = false for a grant with a recipient")
	}
	plain := (&durableRun{tenant: "t1"}).auditRecord("finished", time.Now())
	if plain.OutputsEncrypted {
		t.Error("outputs_encrypted = true for a run without a grant")
	}
}

// TestNoGrantKeepsTempStorage proves the unchanged path: a run without an
// output grant delivers nothing to an app, and the export stays in the
// tenant's temporary store for GetArtifact / /get to find.
func TestNoGrantKeepsTempStorage(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := natsx.WorkspaceBucket(ctx, js, tenancy.KeyFor("https://issuer.test", "t1"), testenv.Keys(t))
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}
	key := natsx.ArtifactKey("th1", "r1", "report.txt")
	body := []byte("kept\n")
	if _, err := store.Put(ctx, tenancy.KeyFor("https://issuer.test", "t1"), "th1", key, bytes.NewReader(body)); err != nil {
		t.Fatalf("put export: %v", err)
	}

	artifacts, err := uploadExports(ctx, store, nil, tenancy.KeyFor("https://issuer.test", "t1"), "t1", nil, "th1", "r1", []string{"report.txt"})
	if err != nil {
		t.Fatalf("uploadExports without a grant: %v", err)
	}
	if len(artifacts) != 0 {
		t.Fatalf("artifacts = %+v, want none", artifacts)
	}
	rc, err := store.Get(ctx, tenancy.KeyFor("https://issuer.test", "t1"), "th1", key)
	if err != nil {
		t.Fatalf("export was removed: %v", err)
	}
	kept, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read export: %v", err)
	}
	if err := rc.Close(); err != nil {
		t.Fatalf("close export: %v", err)
	}
	if !bytes.Equal(kept, body) {
		t.Fatalf("stored export = %q, want %q", kept, body)
	}
}
