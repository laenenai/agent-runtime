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
// Claim idempotently. Both buckets share the same MaxAge backstop; state past
// HeldUntil is refused on every read and swept one hour later.
package heldstate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/keyring"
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
	// metadataHeldUntil is the object metadata key carrying HeldUntil in
	// seconds, so Sweep does not need to decrypt every state. It is verified
	// against the sealed value when the state is read.
	metadataHeldUntil = "ar-held-until"
	// stateRecordType names the seal record address component binding held
	// state to its tenant key, thread and run.
	stateRecordType = "held"
)

// Errors returned for refused reads. Neither carries identifiers or content.
var (
	// ErrExpired is returned when held state is absent, past HeldUntil,
	// unreadable by design (including under another tenant key, or after its
	// thread key was destroyed) or already claimed by another continuation.
	ErrExpired = errors.New("heldstate: held state is expired or unavailable")
	// ErrUnavailable is returned when the keyring, KV or object store cannot
	// be reached, so the caller may retry instead of treating the state as
	// expired.
	ErrUnavailable = errors.New("heldstate: held state store is temporarily unavailable")
)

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
	js      jetstream.JetStream
	bucket  string
	objects jetstream.ObjectStore
	claims  jetstream.KeyValue

	// Test seams, set only from export_test.go.
	beforeClaimCreate func(ctx context.Context, at, run string)
	afterClaimRead    func(ctx context.Context, at, run string)
	afterRetireMark   func(ctx context.Context, at, run string)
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
		TTL:      heldBucketTTL,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	})
	if err != nil {
		return nil, fmt.Errorf("heldstate: open claim bucket %s: %w", claimBucket, err)
	}
	return &Store{
		keys:    keys,
		tk:      tk,
		js:      js,
		bucket:  bucket,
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

func parseHeldUntil(raw string) (int64, bool) {
	if raw == "" {
		return 0, false
	}
	heldUntil, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, false
	}
	return heldUntil, true
}

// unavailable wraps an infrastructure failure so callers can retry rather than
// treat held state as expired.
func unavailable(err error) error {
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
}

// openRunKeyError classifies a failure to open the run key: unreadable-by-design
// cases are ErrExpired, while an unreachable keyring or KV is ErrUnavailable.
func openRunKeyError(err error) error {
	switch {
	case errors.Is(err, runkeys.ErrThreadKeyMismatch),
		errors.Is(err, runkeys.ErrThreadKeyMissing),
		errors.Is(err, keyring.ErrUnwrapFailed),
		errors.Is(err, keyring.ErrKEKDestroyed),
		errors.Is(err, keyring.ErrKEKNotFound),
		errors.Is(err, keyring.ErrInvalidWrappedDEK),
		errors.Is(err, seal.ErrCorrupt),
		errors.Is(err, seal.ErrInvalidDEK),
		errors.Is(err, seal.ErrLimitExceeded),
		errors.Is(err, seal.ErrUnknownLength):
		return ErrExpired
	default:
		return unavailable(err)
	}
}

// readState loads and decrypts a held state. A missing object, missing or bad
// metadata, a run key that does not open under this tenant key, or a record
// that fails to decrypt all fail closed as ErrExpired. An unreachable keyring
// or object store is ErrUnavailable.
func (s *Store) readState(ctx context.Context, name, at, run string) (State, error) {
	obj, err := s.objects.Get(ctx, name)
	if errors.Is(err, jetstream.ErrObjectNotFound) {
		return State{}, ErrExpired
	}
	if err != nil {
		return State{}, unavailable(err)
	}
	info, infoErr := obj.Info()
	if infoErr != nil {
		_ = obj.Close()
		return State{}, unavailable(infoErr)
	}
	ciphertext, readErr := io.ReadAll(obj)
	closeErr := obj.Close()
	if readErr != nil {
		return State{}, unavailable(readErr)
	}
	if closeErr != nil {
		return State{}, unavailable(closeErr)
	}
	heldUntilMeta, ok := parseHeldUntil(info.Metadata[metadataHeldUntil])
	if !ok {
		return State{}, ErrExpired
	}
	sealedKey, err := decodeMetadata(info.Metadata[metadataSealedRunKey])
	if err != nil {
		return State{}, err
	}
	dek, err := s.keys.OpenRunKey(ctx, at, run, sealedKey)
	if err != nil {
		return State{}, openRunKeyError(err)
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
	if st.HeldUntil != heldUntilMeta {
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
	// VerifiedPut owns the write: every chunk publish is acknowledged and
	// checked, the stored chunks are verified before the meta commits, and
	// a failed write never replaces the continuation it was overwriting.
	if _, _, err := natsx.VerifiedPut(ctx, s.js, s.bucket, jetstream.ObjectMeta{
		Name: name,
		Metadata: map[string]string{
			metadataSealedRunKey: encodeMetadata(sealedKey),
			metadataHeldUntil:    strconv.FormatInt(st.HeldUntil, 10),
		},
	}, bytes.NewReader(ciphertext)); err != nil {
		return fmt.Errorf("heldstate: put object: %w", err)
	}
	return nil
}

func isExpired(st State, now time.Time) bool {
	return now.Unix() >= st.HeldUntil
}

// Claim marks the held state for (at, run) claimed by claimant FIRST, then
// reads and decrypts it. Creating the marker before reading closes the
// claim/Release/Create race: a marker whose object has been released cannot be
// recreated after a purge and run the held action twice. If the state turns out
// to be absent or past HeldUntil, Claim deletes its own marker again (a
// compare-and-delete on the marker's revision) before answering ErrExpired, so
// no orphaned claim keeps the hold sweeper from ending the held run; a marker
// it cannot delete is answered as unavailable, so the caller retries. The same
// claimant may retry and receives the state again; another claimant receives
// ErrExpired and its marker is never touched.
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
	if s.beforeClaimCreate != nil {
		s.beforeClaimCreate(ctx, at, run)
	}
	rev, createErr := s.claims.Create(ctx, key, []byte(claimant))
	switch {
	case createErr == nil:
	case errors.Is(createErr, jetstream.ErrKeyExists):
		entry, err := s.claims.Get(ctx, key)
		if errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) {
			return State{}, ErrExpired
		}
		if err != nil {
			return State{}, unavailable(err)
		}
		if string(entry.Value()) != claimant {
			return State{}, ErrExpired
		}
		rev = entry.Revision()
	default:
		return State{}, unavailable(createErr)
	}
	expired := func() (State, error) {
		if err := s.dropMarker(ctx, key, rev); err != nil {
			return State{}, err
		}
		return State{}, ErrExpired
	}
	st, err := s.readState(ctx, name, at, run)
	if errors.Is(err, ErrExpired) {
		return expired()
	}
	if err != nil {
		return State{}, err
	}
	if isExpired(st, now) {
		return expired()
	}
	if s.afterClaimRead != nil {
		s.afterClaimRead(ctx, at, run)
	}
	if _, err := s.objects.GetInfo(ctx, name); err != nil {
		if errors.Is(err, jetstream.ErrObjectNotFound) {
			return expired()
		}
		return State{}, unavailable(err)
	}
	return st, nil
}

// dropMarker deletes the claim marker at key if it is still at revision rev.
// A marker already gone or changed by someone else is left as it is.
func (s *Store) dropMarker(ctx context.Context, key string, rev uint64) error {
	err := s.claims.Purge(ctx, key, jetstream.LastRevision(rev))
	if err == nil || errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) ||
		revisionConflict(err) {
		return nil
	}
	return unavailable(err)
}

// revisionConflict reports a compare-and-delete that lost to a newer revision.
func revisionConflict(err error) bool {
	if errors.Is(err, jetstream.ErrKeyExists) {
		return true
	}
	var apiErr *jetstream.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode == jetstream.JSErrCodeStreamWrongLastSequence
}

// Retire ends a held state that nobody may continue any more, for the hold
// sweeper. It takes the claim marker itself (owner) BEFORE it removes anything,
// so a continuation racing it either already holds the claim (Retire removes
// nothing and returns that claimant) or finds the marker taken and gets
// ErrExpired from Claim: the held action cannot run after a retire. When the
// marker is Retire's own (now or from an earlier try), the object and then the
// marker are removed and the returned holder is empty. It is idempotent.
func (s *Store) Retire(ctx context.Context, at, run, owner string) (string, error) {
	key, err := claimKey(at, run)
	if err != nil {
		return "", err
	}
	if err := checkID("owner", owner); err != nil {
		return "", err
	}
	name, err := objectName(at, run)
	if err != nil {
		return "", err
	}
	if _, err := s.claims.Create(ctx, key, []byte(owner)); err != nil {
		if !errors.Is(err, jetstream.ErrKeyExists) {
			return "", unavailable(err)
		}
		entry, err := s.claims.Get(ctx, key)
		switch {
		case errors.Is(err, jetstream.ErrKeyNotFound), errors.Is(err, jetstream.ErrKeyDeleted):
			return s.Retire(ctx, at, run, owner)
		case err != nil:
			return "", unavailable(err)
		}
		if holder := string(entry.Value()); holder != owner {
			return holder, nil
		}
	}
	if s.afterRetireMark != nil {
		s.afterRetireMark(ctx, at, run)
	}
	if err := s.objects.Delete(ctx, name); err != nil && !errors.Is(err, jetstream.ErrObjectNotFound) {
		return "", unavailable(err)
	}
	if err := s.claims.Purge(ctx, key); err != nil &&
		!errors.Is(err, jetstream.ErrKeyNotFound) &&
		!errors.Is(err, jetstream.ErrKeyDeleted) {
		return "", unavailable(err)
	}
	return "", nil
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
		return State{}, unavailable(err)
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
		return unavailable(err)
	}
	if string(entry.Value()) != claimant {
		return ErrExpired
	}
	name, err := objectName(at, run)
	if err != nil {
		return err
	}
	if err := s.objects.Delete(ctx, name); err != nil && !errors.Is(err, jetstream.ErrObjectNotFound) {
		return unavailable(err)
	}
	if err := s.claims.Purge(ctx, key); err != nil &&
		!errors.Is(err, jetstream.ErrKeyNotFound) &&
		!errors.Is(err, jetstream.ErrKeyDeleted) {
		return unavailable(err)
	}
	return nil
}

// Unclaim gives a claim back without consuming the state: a continuation whose
// re-check failed after Claim (a stop, a tightened ceiling or a cancel landed
// first) deletes its claim marker so the held action stays claimable by a later
// continuation. Only the claimant that owns the claim may give it back; an
// absent claim is a no-op, so a retried Unclaim is idempotent.
func (s *Store) Unclaim(ctx context.Context, at, run, claimant string) error {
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
		return unavailable(err)
	}
	if string(entry.Value()) != claimant {
		return ErrExpired
	}
	if err := s.claims.Purge(ctx, key, jetstream.LastRevision(entry.Revision())); err != nil &&
		!errors.Is(err, jetstream.ErrKeyNotFound) &&
		!errors.Is(err, jetstream.ErrKeyDeleted) {
		return unavailable(err)
	}
	return nil
}

// Discard removes the held-state object and any claim for (at, run) without
// requiring a claimant. It is idempotent and is used when a held run is
// cancelled or shredded.
func (s *Store) Discard(ctx context.Context, at, run string) error {
	key, err := claimKey(at, run)
	if err != nil {
		return err
	}
	name, err := objectName(at, run)
	if err != nil {
		return err
	}
	if err := s.objects.Delete(ctx, name); err != nil && !errors.Is(err, jetstream.ErrObjectNotFound) {
		return unavailable(err)
	}
	if err := s.claims.Purge(ctx, key); err != nil &&
		!errors.Is(err, jetstream.ErrKeyNotFound) &&
		!errors.Is(err, jetstream.ErrKeyDeleted) {
		return unavailable(err)
	}
	return nil
}
