package heldstate

import (
	"context"

	"github.com/nats-io/nats.go/jetstream"
)

// SetBeforeClaimCreateForTest installs a hook invoked in Claim immediately
// before the claim marker is created, and returns a function restoring the
// previous hook. Tests use it to force the claim/Release race deterministically.
func SetBeforeClaimCreateForTest(s *Store, fn func(ctx context.Context, at, run string)) (restore func()) {
	prev := s.beforeClaimCreate
	s.beforeClaimCreate = fn
	return func() { s.beforeClaimCreate = prev }
}

// SetAfterClaimReadForTest installs a hook invoked in Claim after the state has
// been read and before the object-existence re-check.
func SetAfterClaimReadForTest(s *Store, fn func(ctx context.Context, at, run string)) (restore func()) {
	prev := s.afterClaimRead
	s.afterClaimRead = fn
	return func() { s.afterClaimRead = prev }
}

// SetObjectsForTest replaces the object store and returns a restore function.
func SetObjectsForTest(s *Store, objects jetstream.ObjectStore) (restore func()) {
	prev := s.objects
	s.objects = objects
	return func() { s.objects = prev }
}

// SetClaimsForTest replaces the claim KV bucket and returns a restore function.
func SetClaimsForTest(s *Store, claims jetstream.KeyValue) (restore func()) {
	prev := s.claims
	s.claims = claims
	return func() { s.claims = prev }
}
