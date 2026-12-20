// Package approvalstate stores one CAS record per approval in the approvals KV
// bucket. It is the only durable truth for whether an approval is pending,
// decided, held, cancelled or expired.
//
// The record is written only through one CAS on the KV revision. Callers do
// not change it directly: the RunSignals virtual object is the single writer
// (W3-2), so every state change and its signals happen in one exclusive
// handler. A state change carries the actor that won it (Author), which makes
// a replay of the same transition idempotent.
//
// Approval keys are "<tenant key>.<run>.<approval>". Every part reaching the
// KV key is validated with natsx.ValidID first; no raw tenant, run or approval
// value escapes into an error or a log line.
package approvalstate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

const (
	// BucketApprovals is the KV bucket holding approval records.
	BucketApprovals = "approvals"
	// Retention is the bucket's MaxAge: maximum run life (7 days) + maximum
	// hold (7 days) + one day of margin (R2-7).
	Retention = (604800 + 604800 + 86400) * time.Second

	// StatePending is an approval awaiting an answer.
	StatePending = "pending"
	// StateDecided is an approval answered by the app.
	StateDecided = "decided"
	// StateHeld is an approval waiting for a held run's continuation.
	StateHeld = "held"
	// StateCancelled is an approval cancelled before it was answered.
	StateCancelled = "cancelled"
	// StateExpired is an approval whose wait or hold elapsed.
	StateExpired = "expired"
)

// Errors returned for refused lookups.
var (
	ErrNotFound = errors.New("approvalstate: not found")
	ErrConflict = errors.New("approvalstate: revision conflict")
)

// Record is one approval's durable state.
type Record struct {
	State    string `json:"state"`
	Decision string `json:"decision,omitempty"`
	// Approver is the app's opaque, per-tenant keyed id, exactly as signed. It
	// is never logged, put in telemetry or used as a metric label (R3-5).
	Approver string `json:"approver,omitempty"`
	// Author is the actor that won the last transition, for example
	// "run:<run id>", "approve:<command jti>" or "cancel:<key>:<seq>".
	Author  string `json:"author"`
	Outcome string `json:"outcome,omitempty"`
	// Confirmation is the typed phrase a destructive approval needs, carried
	// with the decision so a run woken by the delivery backstop can check it.
	Confirmation string `json:"confirmation,omitempty"`
	// ActionHash is the action hash the approval was created for (§9.1). The
	// gateway verifies a signed command against the record, so a missing
	// approval.requested event cannot let a different action win the CAS.
	ActionHash string `json:"action_hash,omitempty"`
	// StopReason is the run_stopped reason a cancelling transition emitted
	// in the same Transition (RunSignals), stored in the same write. Every
	// later move of the run record to cancelled takes it, so the record
	// always names the run_stopped actually sent. Empty when the transition
	// emitted no run_stopped, and on records written before it was stored.
	StopReason string `json:"stop_reason,omitempty"`
	// Awakeable is the awakeable the run waits on now, when it is not the
	// approval id itself. The run re-arms its wait with a fresh awakeable
	// after a wake the record does not explain (a resolve that did not come
	// from a decision, Task 16b) and registers it here, through
	// RunSignals/Rearm, so every decider resolves the one the run waits on.
	// Empty means the approval id. It is carried across every transition.
	Awakeable string `json:"awakeable,omitempty"`
	Version   int    `json:"version"`
}

// WakeID is the awakeable a decider resolves to wake the run waiting on this
// approval: the re-armed one when set, else the approval id. The payload a
// decider sends is advisory only; the run acts on this record.
func (r Record) WakeID(approvalID string) string {
	if r.Awakeable != "" {
		return r.Awakeable
	}
	return approvalID
}

// Store owns the approvals bucket.
type Store struct {
	js   jetstream.JetStream
	kv   jetstream.KeyValue
	live jetstream.KeyValue
}

// Open opens (creating on first use) the approvals KV bucket with the
// retention bound.
func Open(ctx context.Context, js jetstream.JetStream) (*Store, error) {
	if js == nil {
		return nil, errors.New("approvalstate: jetstream is required")
	}
	kv, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   BucketApprovals,
		TTL:      Retention,
		History:  1,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	})
	if err != nil {
		return nil, fmt.Errorf("approvalstate: open %s: %w", BucketApprovals, err)
	}
	live, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   BucketApprovalsLive,
		TTL:      Retention,
		History:  1,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	})
	if err != nil {
		return nil, fmt.Errorf("approvalstate: open %s: %w", BucketApprovalsLive, err)
	}
	return &Store{js: js, kv: kv, live: live}, nil
}

// Key returns the KV key of one approval: "<tenant key>.<run>.<approval>".
func Key(tk tenancy.Key, run, approval string) (string, error) {
	if tk.IsZero() {
		return "", fmt.Errorf("approvalstate: tenant key: %w", tenancy.ErrInvalidKey)
	}
	if _, err := tenancy.ParseKey(tk.String()); err != nil {
		return "", fmt.Errorf("approvalstate: tenant key: %w", err)
	}
	if !natsx.ValidID(run) {
		return "", fmt.Errorf("approvalstate: run: %w", natsx.ErrInvalidID)
	}
	if !natsx.ValidID(approval) {
		return "", fmt.Errorf("approvalstate: approval: %w", natsx.ErrInvalidID)
	}
	return tk.String() + "." + run + "." + approval, nil
}

// ValidateKey checks a key read back from a Transition input.
func ValidateKey(key string) error {
	if key == "" {
		return fmt.Errorf("approvalstate: key: %w", natsx.ErrInvalidID)
	}
	// The key shape is exactly three dot-separated parts.
	var parts [3]string
	start := 0
	part := 0
	for i := 0; i < len(key); i++ {
		if key[i] != '.' {
			continue
		}
		if part >= 2 {
			return fmt.Errorf("approvalstate: key: %w", natsx.ErrInvalidID)
		}
		parts[part] = key[start:i]
		part++
		start = i + 1
	}
	if part != 2 {
		return fmt.Errorf("approvalstate: key: %w", natsx.ErrInvalidID)
	}
	parts[2] = key[start:]
	if _, err := tenancy.ParseKey(parts[0]); err != nil {
		return fmt.Errorf("approvalstate: key tenant: %w", err)
	}
	if !natsx.ValidID(parts[1]) || !natsx.ValidID(parts[2]) {
		return fmt.Errorf("approvalstate: key: %w", natsx.ErrInvalidID)
	}
	return nil
}

func encode(rec Record) ([]byte, error) {
	raw, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("approvalstate: encode: %w", err)
	}
	return raw, nil
}

func decode(raw []byte) (Record, error) {
	var rec Record
	if err := json.Unmarshal(raw, &rec); err != nil {
		return Record{}, fmt.Errorf("approvalstate: decode: %w", err)
	}
	return rec, nil
}

// Create builds the first pending record for an approval. The approval's author
// is the actor that created it (the run's request step) and actionHash binds
// the record to the action the person is asked to approve. A replay that finds
// the same pending record by the same author and hash returns it unchanged.
func (s *Store) Create(ctx context.Context, key, author, actionHash string) (Record, error) {
	if err := ValidateKey(key); err != nil {
		return Record{}, err
	}
	if author == "" {
		return Record{}, errors.New("approvalstate: create: author is required")
	}
	if actionHash == "" {
		return Record{}, errors.New("approvalstate: create: action hash is required")
	}
	rec := Record{State: StatePending, Author: author, ActionHash: actionHash, Version: 1}
	raw, err := encode(rec)
	if err != nil {
		return Record{}, err
	}
	if _, err := s.kv.Create(ctx, key, raw); err != nil {
		if !isRevisionConflict(err) {
			return Record{}, fmt.Errorf("approvalstate: create: %w", err)
		}
		existing, readErr := s.Get(ctx, key)
		if readErr != nil {
			return Record{}, readErr
		}
		if existing.State == StatePending && existing.Author == author && existing.ActionHash == actionHash {
			s.syncLive(ctx, key, existing.State)
			return existing, nil
		}
		return existing, fmt.Errorf("approvalstate: create: %w", ErrConflict)
	}
	s.syncLive(ctx, key, rec.State)
	return rec, nil
}

// Get reads one approval record. A missing key is ErrNotFound.
func (s *Store) Get(ctx context.Context, key string) (Record, error) {
	if err := ValidateKey(key); err != nil {
		return Record{}, err
	}
	entry, err := s.kv.Get(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) {
		return Record{}, ErrNotFound
	}
	if err != nil {
		return Record{}, fmt.Errorf("approvalstate: get: %w", err)
	}
	return decode(entry.Value())
}

// Transition changes an approval from one state to another with one CAS on the
// KV revision. On a lost race it returns won=false and the current record so
// the caller can apply erratum E-3 or report the stored state. The version is
// the CAS generation: a winning transition bumps it by one.
func (s *Store) Transition(ctx context.Context, key string, from, to Record) (won bool, current Record, err error) {
	if err := ValidateKey(key); err != nil {
		return false, Record{}, err
	}
	if from.State == "" || to.State == "" {
		return false, Record{}, errors.New("approvalstate: transition needs from and to states")
	}
	entry, err := s.kv.Get(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) {
		return false, Record{}, ErrNotFound
	}
	if err != nil {
		return false, Record{}, fmt.Errorf("approvalstate: get for transition: %w", err)
	}
	cur, err := decode(entry.Value())
	if err != nil {
		return false, Record{}, err
	}
	if cur.State != from.State {
		// A retried step whose first try changed the record may have left
		// the live set behind.
		if cur.State != StatePending {
			s.syncLive(ctx, key, cur.State)
		}
		return false, cur, nil
	}
	next := to
	// The action hash is fixed at creation and never changes across transitions.
	next.ActionHash = cur.ActionHash
	// The re-armed awakeable stays, so a decider that reads the record after
	// this transition still resolves the awakeable the run waits on.
	next.Awakeable = cur.Awakeable
	next.Version = cur.Version + 1
	raw, err := encode(next)
	if err != nil {
		return false, Record{}, err
	}
	if _, err := s.kv.Update(ctx, key, raw, entry.Revision()); err != nil {
		if isRevisionConflict(err) {
			cur, readErr := s.Get(ctx, key)
			if readErr != nil {
				return false, Record{}, readErr
			}
			return false, cur, nil
		}
		return false, Record{}, fmt.Errorf("approvalstate: transition: %w", err)
	}
	s.syncLive(ctx, key, next.State)
	return true, next, nil
}

// SetStopReason stores reason on a record in state when it holds none yet, in
// one CAS. A record in another state, or with a reason already stored, is
// returned unchanged: a stored reason is never rewritten. The version (the
// state CAS generation) is not bumped; the state does not change.
func (s *Store) SetStopReason(ctx context.Context, key, state, reason string) (Record, error) {
	if err := ValidateKey(key); err != nil {
		return Record{}, err
	}
	if state == "" || reason == "" {
		return Record{}, errors.New("approvalstate: set stop reason needs a state and a reason")
	}
	for range 8 {
		entry, err := s.kv.Get(ctx, key)
		if errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) {
			return Record{}, ErrNotFound
		}
		if err != nil {
			return Record{}, fmt.Errorf("approvalstate: get for stop reason: %w", err)
		}
		cur, err := decode(entry.Value())
		if err != nil {
			return Record{}, err
		}
		if cur.State != state || cur.StopReason != "" {
			return cur, nil
		}
		cur.StopReason = reason
		raw, err := encode(cur)
		if err != nil {
			return Record{}, err
		}
		if _, err := s.kv.Update(ctx, key, raw, entry.Revision()); err != nil {
			if isRevisionConflict(err) {
				continue
			}
			return Record{}, fmt.Errorf("approvalstate: set stop reason: %w", err)
		}
		return cur, nil
	}
	return Record{}, ErrConflict
}

// SetAwakeable registers the awakeable the run now waits on for a pending
// approval, in one CAS. A record that is no longer pending is returned
// unchanged: the run reads it and acts on it instead of waiting. The version
// (the state CAS generation) is not bumped; the state does not change.
func (s *Store) SetAwakeable(ctx context.Context, key, awakeable string) (Record, error) {
	if err := ValidateKey(key); err != nil {
		return Record{}, err
	}
	if !natsx.ValidID(awakeable) {
		return Record{}, fmt.Errorf("approvalstate: awakeable: %w", natsx.ErrInvalidID)
	}
	for range 8 {
		entry, err := s.kv.Get(ctx, key)
		if errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) {
			return Record{}, ErrNotFound
		}
		if err != nil {
			return Record{}, fmt.Errorf("approvalstate: get for awakeable: %w", err)
		}
		cur, err := decode(entry.Value())
		if err != nil {
			return Record{}, err
		}
		if cur.State != StatePending || cur.Awakeable == awakeable {
			return cur, nil
		}
		cur.Awakeable = awakeable
		raw, err := encode(cur)
		if err != nil {
			return Record{}, err
		}
		if _, err := s.kv.Update(ctx, key, raw, entry.Revision()); err != nil {
			if isRevisionConflict(err) {
				continue
			}
			return Record{}, fmt.Errorf("approvalstate: set awakeable: %w", err)
		}
		return cur, nil
	}
	return Record{}, ErrConflict
}

func isRevisionConflict(err error) bool {
	return errors.Is(err, jetstream.ErrKeyExists)
}
