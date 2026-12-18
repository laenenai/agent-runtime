// Package runkeys implements the tenant → thread → run key hierarchy (§12.7).
//
// A tenant's workspace KEK (keyring, named by natsx.WorkspaceKEKID) wraps one
// long-lived DEK per thread; that thread DEK seals a fresh DEK per run under a
// record address bound to (runkey, tenant key, thread id, run id). Destroying
// the thread key therefore makes every run key of the thread unreadable, while
// every other thread and tenant is unaffected.
//
// All identifiers reaching NATS subjects, bucket names or record addresses are
// validated with natsx.ValidID first. No error or log line from this package
// contains key material.
package runkeys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/seal"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

const (
	// bucketPrefix names the per-tenant KV bucket that stores each thread's
	// wrapped DEK: "threadkeys-<tenant key>".
	bucketPrefix = "threadkeys-"
	// runKeyAddress is the first component of the record address a run key is
	// sealed under.
	runKeyAddress = "runkey"
)

// Errors returned for refused inputs. They never carry key material.
var (
	// ErrThreadKeyMismatch is returned when a stored wrapped DEK names another
	// tenant's KEK or another thread's key id.
	ErrThreadKeyMismatch = errors.New("runkeys: wrapped thread key does not belong to this tenant and thread")
	// errThreadKeyMissing is returned internally when the thread has no key.
	errThreadKeyMissing = errors.New("runkeys: thread key is missing")
)

// Keys owns one tenant key's thread and run keys.
type Keys struct {
	js     jetstream.JetStream
	km     keyring.KeyManager
	tk     tenancy.Key
	bucket string
	kv     jetstream.KeyValue

	// beforeCreate is a test hook invoked after the missing-key read and
	// before the KV Create, so tests can force a lost create race. It is nil
	// in production.
	beforeCreate func(ctx context.Context, at string) error
}

// Open opens the tenant's thread key store, creating the KV bucket
// "threadkeys-<tk>" with history 1 on first use.
func Open(ctx context.Context, js jetstream.JetStream, km keyring.KeyManager, tk tenancy.Key) (*Keys, error) {
	if js == nil {
		return nil, errors.New("runkeys: jetstream is required")
	}
	if km == nil {
		return nil, errors.New("runkeys: key manager is required")
	}
	if tk.IsZero() || !natsx.ValidID(tk.String()) {
		return nil, fmt.Errorf("runkeys: tenant key: %w", natsx.ErrInvalidID)
	}
	bucket := bucketPrefix + tk.String()
	if !natsx.ValidID(bucket) {
		return nil, fmt.Errorf("runkeys: bucket name: %w", natsx.ErrInvalidID)
	}
	kv, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   bucket,
		History:  1,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	})
	if err != nil {
		return nil, fmt.Errorf("runkeys: open bucket: %w", err)
	}
	return &Keys{js: js, km: km, tk: tk, bucket: bucket, kv: kv}, nil
}

// threadKeyID is the keyring key id bound into a thread's wrapped DEK:
// "runkeys:thread:<at>". The ':' separator is allowed by keyring identifiers
// and can never appear in an natsx.ValidID, so a workspace DEK wrapped under
// the same tenant KEK with KeyID(thread) can never collide with a runkeys id.
func threadKeyID(at string) keyring.KeyID {
	return keyring.KeyID("runkeys:thread:" + at)
}

// checkID refuses an identifier that would become part of a KV key, NATS
// subject or record address.
func checkID(label, id string) error {
	if !natsx.ValidID(id) {
		return fmt.Errorf("runkeys: %s: %w", label, natsx.ErrInvalidID)
	}
	return nil
}

// encodeWrapped renders a wrapped DEK for a KV value.
func encodeWrapped(w keyring.WrappedDEK) ([]byte, error) {
	raw, err := w.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("runkeys: encode wrapped key: %w", err)
	}
	return raw, nil
}

// decodeWrapped reads a wrapped DEK from a KV value.
func decodeWrapped(raw []byte) (keyring.WrappedDEK, error) {
	var w keyring.WrappedDEK
	if err := w.UnmarshalBinary(raw); err != nil {
		return keyring.WrappedDEK{}, fmt.Errorf("runkeys: decode wrapped key: %w", err)
	}
	return w, nil
}

// ThreadKey returns the thread's DEK, creating it once under the tenant's KEK
// on first use. Concurrent first callers converge on the record one of them
// created. The caller owns the returned DEK and must Destroy it.
func (k *Keys) ThreadKey(ctx context.Context, at string) (keyring.DEK, error) {
	if err := checkID("thread", at); err != nil {
		return keyring.DEK{}, err
	}
	if dek, err := k.readThreadKey(ctx, at); err == nil {
		return dek, nil
	} else if !errors.Is(err, errThreadKeyMissing) {
		return keyring.DEK{}, err
	}

	kekID := natsx.WorkspaceKEKID(k.tk)
	keyID := threadKeyID(at)
	dek, wrapped, err := k.km.GenerateDEK(ctx, kekID, keyID)
	if err != nil {
		return keyring.DEK{}, fmt.Errorf("runkeys: create thread key: %w", err)
	}
	value, err := encodeWrapped(wrapped)
	if err != nil {
		dek.Destroy()
		return keyring.DEK{}, err
	}
	if k.beforeCreate != nil {
		if err := k.beforeCreate(ctx, at); err != nil {
			dek.Destroy()
			return keyring.DEK{}, fmt.Errorf("runkeys: before create: %w", err)
		}
	}
	if _, err := k.kv.Create(ctx, at, value); err != nil {
		if errors.Is(err, jetstream.ErrKeyExists) {
			dek.Destroy()
			existing, readErr := k.readThreadKey(ctx, at)
			if readErr != nil {
				return keyring.DEK{}, readErr
			}
			return existing, nil
		}
		dek.Destroy()
		return keyring.DEK{}, fmt.Errorf("runkeys: record thread key: %w", err)
	}
	return dek, nil
}

// readThreadKey reads and unwraps an existing thread key without creating one.
func (k *Keys) readThreadKey(ctx context.Context, at string) (keyring.DEK, error) {
	entry, err := k.kv.Get(ctx, at)
	if errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) {
		return keyring.DEK{}, errThreadKeyMissing
	}
	if err != nil {
		return keyring.DEK{}, fmt.Errorf("runkeys: read thread key: %w", err)
	}
	wrapped, err := decodeWrapped(entry.Value())
	if err != nil {
		return keyring.DEK{}, err
	}
	if wrapped.KEKID != natsx.WorkspaceKEKID(k.tk) || wrapped.KeyID != threadKeyID(at) {
		return keyring.DEK{}, ErrThreadKeyMismatch
	}
	dek, err := k.km.UnwrapDEK(ctx, wrapped)
	if err != nil {
		return keyring.DEK{}, fmt.Errorf("runkeys: unwrap thread key: %w", err)
	}
	return dek, nil
}

// runKeyAddr returns the record address a run key is sealed under, bound to
// the tenant key, thread id and run id.
func (k *Keys) runKeyAddr(at, run string) (seal.RecordAddress, error) {
	addr, err := seal.NewRecordAddress(runKeyAddress, k.tk.String(), at, run)
	if err != nil {
		return seal.RecordAddress{}, fmt.Errorf("runkeys: run key address: %w", err)
	}
	return addr, nil
}

// NewRunKey mints a fresh run DEK and returns it with its sealed form. The
// sealed form is encrypted under the thread's DEK and bound to
// ("runkey", tenant key, thread, run). The caller owns the returned DEK.
func (k *Keys) NewRunKey(ctx context.Context, at, run string) (keyring.DEK, []byte, error) {
	if err := checkID("thread", at); err != nil {
		return keyring.DEK{}, nil, err
	}
	if err := checkID("run", run); err != nil {
		return keyring.DEK{}, nil, err
	}
	threadDEK, err := k.ThreadKey(ctx, at)
	if err != nil {
		return keyring.DEK{}, nil, err
	}
	defer threadDEK.Destroy()

	dek, err := keyring.NewDEK()
	if err != nil {
		return keyring.DEK{}, nil, fmt.Errorf("runkeys: mint run key: %w", err)
	}
	addr, err := k.runKeyAddr(at, run)
	if err != nil {
		dek.Destroy()
		return keyring.DEK{}, nil, err
	}
	var buf bytes.Buffer
	w, err := seal.NewRecordWriter(&buf, threadDEK, addr, seal.Limits{})
	if err != nil {
		dek.Destroy()
		return keyring.DEK{}, nil, fmt.Errorf("runkeys: seal run key: %w", err)
	}
	if _, err := w.Write(dek.Bytes()); err != nil {
		_ = w.Close()
		dek.Destroy()
		return keyring.DEK{}, nil, fmt.Errorf("runkeys: seal run key: %w", err)
	}
	if err := w.Close(); err != nil {
		dek.Destroy()
		return keyring.DEK{}, nil, fmt.Errorf("runkeys: seal run key: %w", err)
	}
	return dek, buf.Bytes(), nil
}

// OpenRunKey opens a sealed run key under the thread's DEK. It uses the
// existing thread key only: after DestroyThreadKey it fails rather than
// resurrecting a thread key.
func (k *Keys) OpenRunKey(ctx context.Context, at, run string, sealed []byte) (keyring.DEK, error) {
	if err := checkID("thread", at); err != nil {
		return keyring.DEK{}, err
	}
	if err := checkID("run", run); err != nil {
		return keyring.DEK{}, err
	}
	if len(sealed) == 0 {
		return keyring.DEK{}, errors.New("runkeys: sealed run key is empty")
	}
	threadDEK, err := k.readThreadKey(ctx, at)
	if err != nil {
		return keyring.DEK{}, fmt.Errorf("runkeys: open run key: %w", err)
	}
	defer threadDEK.Destroy()

	addr, err := k.runKeyAddr(at, run)
	if err != nil {
		return keyring.DEK{}, err
	}
	r, err := seal.NewRecordReader(bytes.NewReader(sealed), threadDEK, addr, seal.Limits{})
	if err != nil {
		return keyring.DEK{}, fmt.Errorf("runkeys: open run key: %w", err)
	}
	plaintext, err := io.ReadAll(r)
	if err != nil {
		return keyring.DEK{}, fmt.Errorf("runkeys: open run key: %w", err)
	}
	defer clear(plaintext)
	dek, err := keyring.DEKFrom(plaintext)
	if err != nil {
		return keyring.DEK{}, fmt.Errorf("runkeys: open run key: %w", err)
	}
	return dek, nil
}

// DestroyThreadKey removes the thread's wrapped DEK and every revision or
// backing-stream message for its subject, so every run key sealed under it
// becomes unreadable. It is idempotent.
func (k *Keys) DestroyThreadKey(ctx context.Context, at string) error {
	if err := checkID("thread", at); err != nil {
		return err
	}
	if err := k.kv.Purge(ctx, at); err != nil &&
		!errors.Is(err, jetstream.ErrKeyNotFound) &&
		!errors.Is(err, jetstream.ErrKeyDeleted) {
		return fmt.Errorf("runkeys: purge thread key: %w", err)
	}
	// KV Purge leaves a rollup marker on the subject. Purge the subject on the
	// backing stream as well so no message for it remains at all (R2-7).
	stream, err := k.js.Stream(ctx, "KV_"+k.bucket)
	if err != nil {
		return fmt.Errorf("runkeys: open thread key stream: %w", err)
	}
	subject := "$KV." + k.bucket + "." + at
	if err := stream.Purge(ctx, jetstream.WithPurgeSubject(subject)); err != nil {
		return fmt.Errorf("runkeys: purge thread key subject: %w", err)
	}
	if _, err := stream.GetLastMsgForSubject(ctx, subject); err == nil {
		return errors.New("runkeys: thread key message remains after destroy")
	} else if !errors.Is(err, jetstream.ErrMsgNotFound) {
		return fmt.Errorf("runkeys: verify thread key removal: %w", err)
	}
	return nil
}
