package heldstate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/seal"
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

// ReSealWithAddressForTest writes st for (at, run) under the right run key for
// (at, run), but seals the state under the held-state address for addressRun.
// Tests use it to isolate the held-state address binding from the run key
// binding.
func ReSealWithAddressForTest(ctx context.Context, s *Store, at, run, addressRun string, st State) error {
	name, err := objectName(at, run)
	if err != nil {
		return err
	}
	plaintext, err := json.Marshal(st)
	if err != nil {
		return err
	}
	defer clear(plaintext)
	dek, sealedKey, err := s.keys.NewRunKey(ctx, at, run)
	if err != nil {
		return err
	}
	defer dek.Destroy()
	addr, err := s.stateAddress(at, addressRun)
	if err != nil {
		return err
	}
	ciphertext, err := seal.EncryptRecord(dek, addr, plaintext, seal.Limits{})
	if err != nil {
		return err
	}
	_, err = s.objects.Put(ctx, jetstream.ObjectMeta{
		Name: name,
		Metadata: map[string]string{
			metadataSealedRunKey: base64.RawURLEncoding.EncodeToString(sealedKey),
			metadataHeldUntil:    strconv.FormatInt(st.HeldUntil, 10),
		},
	}, bytes.NewReader(ciphertext))
	return err
}

// SetAfterRetireMarkForTest installs a hook invoked in Retire after its marker
// was written and before the state is removed.
func SetAfterRetireMarkForTest(s *Store, fn func(ctx context.Context, at, run string)) (restore func()) {
	prev := s.afterRetireMark
	s.afterRetireMark = fn
	return func() { s.afterRetireMark = prev }
}
