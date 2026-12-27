// Package blobtest is the authoritative apphost blob conformance suite. A
// factory provides fresh isolated state for every named subtest.
package blobtest

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/domain"
)

const (
	issuerA = domain.Issuer("https://a.example")
	issuerB = domain.Issuer("https://b.example")
	hashA   = domain.SkillHash("sha256:1111111111111111111111111111111111111111111111111111111111111111")
	hashB   = domain.SkillHash("sha256:2222222222222222222222222222222222222222222222222222222222222222")
)

// Option configures a suite run.
type Option func(*suiteConfig)

type suiteConfig struct {
	rawWrite func(t *testing.T, s blob.Store, k blob.Key, data []byte)
}

// WithRawWrite supplies the adapter's own way to place an object its Put
// would refuse. GetOversizeTooLarge needs it: the size bound is enforced by
// Put, so only the adapter can place an oversize object.
func WithRawWrite(rawWrite func(t *testing.T, s blob.Store, k blob.Key, data []byte)) Option {
	return func(c *suiteConfig) { c.rawWrite = rawWrite }
}

// RunBlobSuite runs the complete blob conformance contract against a fresh
// store for each named subtest.
func RunBlobSuite(t *testing.T, newStore func(t *testing.T) blob.Store, opts ...Option) {
	t.Helper()
	cfg := suiteConfig{}
	for _, opt := range opts {
		opt(&cfg)
	}

	t.Run("PutGetRoundTrip", func(t *testing.T) {
		s := newStore(t)
		ctx := context.Background()
		if err := s.Ping(ctx); err != nil {
			t.Fatalf("Ping() = %v, want nil", err)
		}
		k := blob.KeyFor(issuerA, hashA)
		data := []byte("bundle-bytes-a")
		if err := s.Put(ctx, k, data); err != nil {
			t.Fatalf("Put() = %v", err)
		}
		got, err := s.Get(ctx, k)
		if err != nil {
			t.Fatalf("Get() = %v", err)
		}
		if !bytes.Equal(got, data) {
			t.Errorf("Get() round trip = %q, want %q", got, data)
		}
	})
	t.Run("GetAbsentNotFound", func(t *testing.T) {
		s := newStore(t)
		got, err := s.Get(context.Background(), blob.KeyFor(issuerA, hashA))
		if !errors.Is(err, blob.ErrNotFound) {
			t.Fatalf("Get(absent) error = %v, want ErrNotFound", err)
		}
		if got != nil {
			t.Errorf("Get(absent) returned %d bytes", len(got))
		}
	})
	t.Run("PutExistingKeepsFirst", func(t *testing.T) {
		s := newStore(t)
		ctx := context.Background()
		k := blob.KeyFor(issuerA, hashB)
		if err := s.Put(ctx, k, []byte("first-bundle")); err != nil {
			t.Fatalf("Put(first) = %v", err)
		}
		if err := s.Put(ctx, k, []byte("second-bundle")); err != nil {
			t.Fatalf("Put(second) = %v", err)
		}
		got, err := s.Get(ctx, k)
		if err != nil {
			t.Fatalf("Get() = %v", err)
		}
		if string(got) != "first-bundle" {
			t.Errorf("second Put overwrote the first writer: got %q", got)
		}
	})
	t.Run("KeysSeparateIssuers", func(t *testing.T) {
		s := newStore(t)
		ctx := context.Background()
		kA := blob.KeyFor(issuerA, hashA)
		kB := blob.KeyFor(issuerB, hashA)
		if kA.String() == kB.String() {
			t.Fatalf("the same hash under two issuers shares one key")
		}
		if err := s.Put(ctx, kA, []byte("issuer-a-bundle")); err != nil {
			t.Fatalf("Put(A) = %v", err)
		}
		if err := s.Put(ctx, kB, []byte("issuer-b-bundle")); err != nil {
			t.Fatalf("Put(B) = %v", err)
		}
		gotA, err := s.Get(ctx, kA)
		if err != nil || string(gotA) != "issuer-a-bundle" {
			t.Errorf("Get(A) = %q, %v", gotA, err)
		}
		gotB, err := s.Get(ctx, kB)
		if err != nil || string(gotB) != "issuer-b-bundle" {
			t.Errorf("Get(B) = %q, %v", gotB, err)
		}
	})
	t.Run("PutGetRefuseZeroKey", func(t *testing.T) {
		s := newStore(t)
		ctx := context.Background()
		if err := s.Put(ctx, blob.Key{}, []byte("bundle")); err == nil {
			t.Error("Put accepted the zero key (unvalidated issuer or hash)")
		}
		if _, err := s.Get(ctx, blob.Key{}); err == nil {
			t.Error("Get accepted the zero key (unvalidated issuer or hash)")
		}
	})
	t.Run("GetOversizeTooLarge", func(t *testing.T) {
		if cfg.rawWrite == nil {
			t.Fatal("GetOversizeTooLarge requires blobtest.WithRawWrite")
		}
		s := newStore(t)
		k := blob.KeyFor(issuerA, hashA)
		cfg.rawWrite(t, s, k, make([]byte, blob.MaxBundleBytes+1))
		got, err := s.Get(context.Background(), k)
		if !errors.Is(err, blob.ErrTooLarge) {
			t.Fatalf("Get(oversize) error = %v, want ErrTooLarge", err)
		}
		if got != nil {
			t.Errorf("Get(oversize) returned %d bytes", len(got))
		}
	})
}
