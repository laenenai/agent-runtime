// Package heldstate stores the sealed state of a run waiting for an approval
// (§9a, §12.7).
//
// A held run's continuation state — the previous run, the approval it is waiting
// on, the pending tool and its arguments, the conversation messages and the
// restart counters — is sealed under that run's key and written to the tenant's
// "held-<tenant key>" object store. The sealed run key travels in the object's
// metadata, so the object is self-describing for the same tenant key and
// unreadable under any other. Nothing readable in the object, its metadata or
// an error from this package contains the arguments, messages or any key
// material.
//
// A continuation claims the state exactly once: the first claimant writes a
// marker to the tenant's "heldclaim-<tenant key>" KV bucket with Create, and
// every other claimant receives ErrExpired. The same claimant may retry its
// Claim idempotently. State past HeldUntil is refused on every read, objects
// are swept one hour later, and the bucket's MaxAge is the final backstop.
package heldstate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/runkeys"
	"github.com/laenenai/agent-runtime/internal/seal"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

const (
	heldBucketPrefix      = "held-"
	heldClaimBucketPrefix = "heldclaim-"
	// heldBucketTTL is the bucket MaxAge backstop: the maximum run life
	// (604800 s) and maximum hold (604800 s) with a margin (7200 s).
	heldBucketTTL = (604800 + 7200) * time.Second
	// sweepGraceSeconds is how long past HeldUntil an object is kept before
	// Sweep removes it.
	sweepGraceSeconds = 3600
	// metadataSealedRunKey is the object metadata key holding the base64url
	// sealed run key that the state ciphertext is encrypted under.
	metadataSealedRunKey = "ar-sealed-run-key"
	// stateRecordType names the seal record address component binding held
	// state to its tenant key, thread and run.
	stateRecordType = "held"
)

// ErrExpired is returned when held state is absent, past HeldUntil, unreadable
// (including under another tenant key) or already claimed by another
// continuation. It carries no identifiers or content.
var ErrExpired = errors.New("heldstate: held state is expired or unavailable")

// State is the durable state of a run held awaiting an approval.
type State struct {
	PrevRunID  string
	MJTI       string
	ApprovalID string
	Tool       string
	ActionHash string
	Arguments  json.RawMessage
	Label      labels.Label
	Messages   []llm.Message
	Approvals  int
	HeldUntil  int64
	Skill      string
	SkillHash  string
}

// Store owns one tenant key's held-state objects and claim markers.
type Store struct {
	keys    *runkeys.Keys
	tk      tenancy.Key
	objects jetstream.ObjectStore
	claims  jetstream.KeyValue
}

// Open opens the tenant's held-state object store and claim bucket, creating
// them on first use.
func Open(ctx context.Context, js jetstream.JetStream, keys *runkeys.Keys, tk tenancy.Key) (*Store, error) {
	if js == nil {
		return nil, errors.New("heldstate: jetstream is required")
	}
	if keys == nil {
		return nil, errors.New("heldstate: run keys are required")
	}
	if tk.IsZero() || !natsx.ValidID(tk.String()) {
		return nil, fmt.Errorf("heldstate: tenant key: %w", natsx.ErrInvalidID)
	}
	bucket := heldBucketPrefix + tk.String()
	claimBucket := heldClaimBucketPrefix + tk.String()
	if !natsx.ValidID(bucket) || !natsx.ValidID(claimBucket) {
		return nil, fmt.Errorf("heldstate: bucket name: %w", natsx.ErrInvalidID)
	}
	objects, err := js.CreateOrUpdateObjectStore(ctx, jetstream.ObjectStoreConfig{
		Bucket:   bucket,
		TTL:      heldBucketTTL,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	})
	if err != nil {
		return nil, fmt.Errorf("heldstate: open object bucket %s: %w", bucket, err)
	}
	claims, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   claimBucket,
		History:  1,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	})
	if err != nil {
		return nil, fmt.Errorf("heldstate: open claim bucket %s: %w", claimBucket, err)
	}
	return &Store{
		keys:    keys,
		tk:      tk,
		objects: objects,
		claims:  claims,
	}, nil
}

// checkID refuses an identifier that would become part of an object name, KV
// key or record address.
func checkID(label, id string) error {
	if !natsx.ValidID(id) {
		return fmt.Errorf("heldstate: %s: %w", label, natsx.ErrInvalidID)
	}
	return nil
}

func objectName(at, run string) (string, error) {
	if err := checkID("thread", at); err != nil {
		return "", err
	}
	if err := checkID("run", run); err != nil {
		return "", err
	}
	return at + "/" + run, nil
}

func claimKey(at, run string) (string, error) {
	if err := checkID("thread", at); err != nil {
		return "", err
	}
	if err := checkID("run", run); err != nil {
		return "", err
	}
	return at + "." + run, nil
}

func (s *Store) stateAddress(at, run string) (seal.RecordAddress, error) {
	addr, err := seal.NewRecordAddress(stateRecordType, s.tk.String(), at, run)
	if err != nil {
		return seal.RecordAddress{}, fmt.Errorf("heldstate: state address: %w", err)
	}
	return addr, nil
}

func encodeMetadata(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeMetadata(encoded string) ([]byte, error) {
	if encoded == "" {
		return nil, ErrExpired
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, ErrExpired
	}
	return raw, nil
}

// readState loads and decrypts a held state. A missing object, missing or bad
// metadata, a run key that does not open under this tenant key, or a record
// that fails to decrypt all fail closed as ErrExpired.
func (s *Store) readState(ctx context.Context, name, at, run string) (State, error) {
	obj, err := s.objects.Get(ctx, name)
	if errors.Is(err, jetstream.ErrObjectNotFound) {
		return State{}, ErrExpired
	}
	if err != nil {
		return State{}, fmt.Errorf("heldstate: read object: %w", err)
	}
	info, infoErr := obj.Info()
	if infoErr != nil {
		_ = obj.Close()
		return State{}, ErrExpired
	}
	ciphertext, readErr := io.ReadAll(obj)
	closeErr := obj.Close()
	if readErr != nil {
		return State{}, fmt.Errorf("heldstate: read object bytes: %w", readErr)
	}
	if closeErr != nil {
		return State{}, fmt.Errorf("heldstate: close object: %w", closeErr)
	}
	sealedKey, err := decodeMetadata(info.Metadata[metadataSealedRunKey])
	if err != nil {
		return State{}, err
	}
	dek, err := s.keys.OpenRunKey(ctx, at, run, sealedKey)
	if err != nil {
		if ctx.Err() != nil {
			return State{}, ctx.Err()
		}
		return State{}, ErrExpired
	}
	defer dek.Destroy()
	addr, err := s.stateAddress(at, run)
	if err != nil {
		return State{}, err
	}
	plaintext, err := seal.DecryptRecord(dek, addr, ciphertext, seal.Limits{})
	if err != nil {
		return State{}, ErrExpired
	}
	defer clear(plaintext)
	var st State
	if err := json.Unmarshal(plaintext, &st); err != nil {
		return State{}, ErrExpired
	}
	return st, nil
}

// Put seals st under a fresh run key for (at, run) and writes it to the
// tenant's held-state object store. The run key's sealed form travels in the
// object metadata.
func (s *Store) Put(ctx context.Context, at, run string, st State) error {
	name, err := objectName(at, run)
	if err != nil {
		return err
	}
	plaintext, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("heldstate: encode state: %w", err)
	}
	defer clear(plaintext)
	dek, sealedKey, err := s.keys.NewRunKey(ctx, at, run)
	if err != nil {
		return fmt.Errorf("heldstate: create run key: %w", err)
	}
	defer dek.Destroy()
	addr, err := s.stateAddress(at, run)
	if err != nil {
		return err
	}
	ciphertext, err := seal.EncryptRecord(dek, addr, plaintext, seal.Limits{})
	if err != nil {
		return fmt.Errorf("heldstate: seal state: %w", err)
	}
	_, err = s.objects.Put(ctx, jetstream.ObjectMeta{
		Name:     name,
		Metadata: map[string]string{metadataSealedRunKey: encodeMetadata(sealedKey)},
	}, bytes.NewReader(ciphertext))
	if err != nil {
		return fmt.Errorf("heldstate: put object: %w", err)
	}
	return nil
}

func isExpired(st State, now time.Time) bool {
	return now.Unix() >= st.HeldUntil
}

// Claim reads the held state for (at, run) and marks it claimed by claimant.
// The first claimant wins with a KV Create; the same claimant may retry and
// receives the state again. Another claimant, an absent state, or state past
// HeldUntil receives ErrExpired.
func (s *Store) Claim(ctx context.Context, at, run, claimant string, now time.Time) (State, error) {
	key, err := claimKey(at, run)
	if err != nil {
		return State{}, err
	}
	if err := checkID("claimant", claimant); err != nil {
		return State{}, err
	}
	name, err := objectName(at, run)
	if err != nil {
		return State{}, err
	}
	st, err := s.readState(ctx, name, at, run)
	if err != nil {
		return State{}, err
	}
	if isExpired(st, now) {
		return State{}, ErrExpired
	}
	_, err = s.claims.Create(ctx, key, []byte(claimant))
	if err == nil {
		return st, nil
	}
	if !errors.Is(err, jetstream.ErrKeyExists) {
		return State{}, fmt.Errorf("heldstate: create claim: %w", err)
	}
	entry, err := s.claims.Get(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) {
		return State{}, ErrExpired
	}
	if err != nil {
		return State{}, fmt.Errorf("heldstate: read claim: %w", err)
	}
	if string(entry.Value()) != claimant {
		return State{}, ErrExpired
	}
	return st, nil
}

// Peek reads the held state without claiming it. It returns ErrExpired when the
// state is absent, past HeldUntil, or has already been claimed.
func (s *Store) Peek(ctx context.Context, at, run string, now time.Time) (State, error) {
	key, err := claimKey(at, run)
	if err != nil {
		return State{}, err
	}
	name, err := objectName(at, run)
	if err != nil {
		return State{}, err
	}
	st, err := s.readState(ctx, name, at, run)
	if err != nil {
		return State{}, err
	}
	if isExpired(st, now) {
		return State{}, ErrExpired
	}
	if _, err := s.claims.Get(ctx, key); err == nil {
		return State{}, ErrExpired
	} else if !errors.Is(err, jetstream.ErrKeyNotFound) && !errors.Is(err, jetstream.ErrKeyDeleted) {
		return State{}, fmt.Errorf("heldstate: read claim: %w", err)
	}
	return st, nil
}

// Release deletes the held-state object and claim after the continuation has
// journaled the state. Only the claimant that owns the claim may release it.
func (s *Store) Release(ctx context.Context, at, run, claimant string) error {
	key, err := claimKey(at, run)
	if err != nil {
		return err
	}
	if err := checkID("claimant", claimant); err != nil {
		return err
	}
	entry, err := s.claims.Get(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("heldstate: read claim: %w", err)
	}
	if string(entry.Value()) != claimant {
		return ErrExpired
	}
	name, err := objectName(at, run)
	if err != nil {
		return err
	}
	if err := s.objects.Delete(ctx, name); err != nil && !errors.Is(err, jetstream.ErrObjectNotFound) {
		return fmt.Errorf("heldstate: delete object: %w", err)
	}
	if err := s.claims.Purge(ctx, key); err != nil &&
		!errors.Is(err, jetstream.ErrKeyNotFound) &&
		!errors.Is(err, jetstream.ErrKeyDeleted) {
		return fmt.Errorf("heldstate: delete claim: %w", err)
	}
	return nil
}
