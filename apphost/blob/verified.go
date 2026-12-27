package blob

import (
	"bytes"
	"context"
	"fmt"

	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/sdk/go/core/skillhash"
)

// VerifiedPut checks data as a skill bundle (skill hash v1) before anything
// is stored, then stores it under its own hash and returns the check result
// with the storage key. A refused bundle yields *skillhash.Refusal and
// nothing is stored: the hash is computed first and the object key follows
// from it.
func VerifiedPut(ctx context.Context, s Store, iss domain.Issuer, data []byte) (skillhash.Result, Key, error) {
	result, err := skillhash.FromBundle(bytes.NewReader(data))
	if err != nil {
		return skillhash.Result{}, Key{}, err
	}
	hash, err := domain.ParseSkillHash(result.Hash)
	if err != nil {
		return result, Key{}, fmt.Errorf("apphost/blob: unparsable bundle hash: %w", err)
	}
	key := KeyFor(iss, hash)
	if key == (Key{}) {
		return result, Key{}, errInvalidInput
	}
	if err := s.Put(ctx, key, data); err != nil {
		return result, key, err
	}
	return result, key, nil
}

// VerifiedGet reads the bundle stored under iss and want, re-verifies the
// bytes with skill hash v1 on exactly the bytes it returns, and refuses with
// ErrIntegrity when they do not hash to want. No byte that was not verified
// is ever returned.
func VerifiedGet(ctx context.Context, s Store, iss domain.Issuer, want domain.SkillHash) ([]byte, error) {
	key := KeyFor(iss, want)
	if key == (Key{}) {
		return nil, errInvalidInput
	}
	data, err := s.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	result, err := skillhash.FromBundle(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIntegrity, err)
	}
	if domain.SkillHash(result.Hash) != want {
		return nil, ErrIntegrity
	}
	return data, nil
}
