package blob_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/blob/memblob"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/sdk/go/core/skillhash"
)

const fixturesDir = "../../docs/contracts/app-runtime-v1/fixtures"

// TestVerifiedPutFixture01 pins that a packed directory fixture verifies to
// its expected.json hash and lands under its own key.
func TestVerifiedPutFixture01(t *testing.T) {
	data := apphosttest.Bundle(t, filepath.Join(fixturesDir, "01-minimal"))
	mb := memblob.New()
	result, key, err := blob.VerifiedPut(context.Background(), mb, issuerHDM, data)
	if err != nil {
		t.Fatalf("VerifiedPut() = %v", err)
	}
	if result.Hash != fixture01Hash {
		t.Errorf("hash = %q, want %q", result.Hash, fixture01Hash)
	}
	hash, err := domain.ParseSkillHash(fixture01Hash)
	if err != nil {
		t.Fatal(err)
	}
	if key.String() != blob.KeyFor(issuerHDM, hash).String() {
		t.Errorf("key = %q, want KeyFor(issuer, hash)", key.String())
	}
}

// TestVerifiedPutRefusesSymlink pins that a refused bundle stores nothing and
// surfaces the skillhash refusal code.
func TestVerifiedPutRefusesSymlink(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(fixturesDir, "refused", "symlink.tar.gz"))
	if err != nil {
		t.Fatal(err)
	}
	mb := memblob.New()
	_, _, err = blob.VerifiedPut(context.Background(), mb, issuerHDM, raw)
	if err == nil {
		t.Fatal("VerifiedPut accepted a symlink bundle")
	}
	var refusal *skillhash.Refusal
	if !errors.As(err, &refusal) {
		t.Fatalf("error = %v, want *skillhash.Refusal", err)
	}
	if refusal.Code != "bad_entry_type" {
		t.Errorf("refusal code = %q, want bad_entry_type", refusal.Code)
	}
	hash, err := domain.ParseSkillHash(fixture01Hash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mb.Get(context.Background(), blob.KeyFor(issuerHDM, hash)); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("a refused bundle left an object behind: %v", err)
	}
}

// TestVerifiedGetDetectsTamper pins that the served bytes are re-verified: a
// replaced object that does not hash to the requested digest is never
// returned.
func TestVerifiedGetDetectsTamper(t *testing.T) {
	one := apphosttest.Bundle(t, filepath.Join(fixturesDir, "01-minimal"))
	two := apphosttest.Bundle(t, filepath.Join(fixturesDir, "02-scripts"))
	mb := memblob.New()
	result, key, err := blob.VerifiedPut(context.Background(), mb, issuerHDM, one)
	if err != nil {
		t.Fatal(err)
	}
	want, err := domain.ParseSkillHash(result.Hash)
	if err != nil {
		t.Fatal(err)
	}
	got, err := blob.VerifiedGet(context.Background(), mb, issuerHDM, want)
	if err != nil {
		t.Fatalf("VerifiedGet() = %v", err)
	}
	if !bytes.Equal(got, one) {
		t.Fatal("VerifiedGet did not return the stored bytes")
	}
	mb.Replace(key, two)
	if got, err := blob.VerifiedGet(context.Background(), mb, issuerHDM, want); !errors.Is(err, blob.ErrIntegrity) {
		t.Errorf("tampered read = %d bytes, %v; want ErrIntegrity", len(got), err)
	}
}
