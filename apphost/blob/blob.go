// Package blob is apphost's bundle object-store port: content-addressed by
// skill hash v1, keyed per issuer, first writer wins. The blobtest suite is
// authoritative for the put/get semantics.
//
// No error, log line or audit row from this package or its adapters ever
// carries a bundle's bytes, its qualified name, or an endpoint URL: a key is
// an app key and a digest, and refusal reasons are codes.
package blob

import (
	"context"
	"errors"

	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/sdk/go/core"
)

// MaxBundleBytes is the largest bundle any Store puts or gets (README §3.2:
// 20 MiB).
const MaxBundleBytes = 20 * 1024 * 1024

// Stable blob failure categories.
var (
	ErrNotFound    = errors.New("apphost/blob: not found")
	ErrTooLarge    = errors.New("apphost/blob: object too large")
	ErrIntegrity   = errors.New("apphost/blob: bundle does not match its hash")
	ErrUnavailable = errors.New("apphost/blob: unavailable")
)

// errInvalidInput refuses an issuer or hash that failed validation. It never
// says which one or carries the value: an issuer is configuration and a hash
// is content.
var errInvalidInput = errors.New("apphost/blob: invalid issuer or hash")

// Key is a bundle object key. Both fields are unexported and KeyFor is the
// only constructor, so no unvalidated value can become a storage path: an
// invalid issuer or hash yields the zero Key, which every Store refuses.
type Key struct {
	app string
	hex string
}

// KeyFor derives the storage key of one issuer's bundle with one skill hash
// (ADR 0010 §7): bundles/v1/<core.AppKey(issuer)>/<hash hex>.tar.gz. The
// issuer and the hash are validated here because the key is the only value
// that reaches a file path or an object key.
func KeyFor(iss domain.Issuer, h domain.SkillHash) Key {
	if _, err := domain.ParseIssuer(string(iss)); err != nil {
		return Key{}
	}
	if _, err := domain.ParseSkillHash(string(h)); err != nil {
		return Key{}
	}
	return Key{app: core.AppKey(string(iss)), hex: h.Hex()}
}

// String returns the object-store key.
func (k Key) String() string {
	return "bundles/v1/" + k.app + "/" + k.hex + ".tar.gz"
}

// Store is the bundle object-store port.
type Store interface {
	// Put stores data under k. First writer wins: an existing key is left
	// as it is and nil is returned.
	Put(ctx context.Context, k Key, data []byte) error
	// Get reads the object under k, at most MaxBundleBytes+1 bytes; a larger
	// object is ErrTooLarge.
	Get(ctx context.Context, k Key) ([]byte, error)
	Ping(ctx context.Context) error
}
