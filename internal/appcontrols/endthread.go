package appcontrols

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
	// BucketThreadEnds is the permanent KV bucket of end_thread tombstones.
	BucketThreadEnds = natsx.KVThreadEnds

	threadEndPrefix = "appended."
)

// threadEndRecord is the tombstone value. It holds only the end time: the key
// already names the issuer key and derived thread id, and no tenant data is
// stored (§12.6).
type threadEndRecord struct {
	EndedAt int64 `json:"ended_at"`
}

// EndKey builds the tombstone key appended.<issuer key>.<thread>. Both
// segments are validated before they reach the KV key.
func EndKey(issuer tenancy.IssuerKey, at string) (string, error) {
	if issuer.IsZero() {
		return "", fmt.Errorf("appcontrols: issuer key: %w", tenancy.ErrInvalidKey)
	}
	if _, err := tenancy.ParseIssuerKey(issuer.String()); err != nil {
		return "", fmt.Errorf("appcontrols: issuer key: %w", err)
	}
	if !natsx.ValidID(at) {
		return "", fmt.Errorf("appcontrols: thread: %w", natsx.ErrInvalidID)
	}
	return threadEndPrefix + issuer.String() + "." + at, nil
}

func decodeThreadEnd(raw []byte) (threadEndRecord, error) {
	var rec threadEndRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return threadEndRecord{}, fmt.Errorf("%w: decode thread tombstone: %w", ErrInvalidRecord, err)
	}
	if rec.EndedAt <= 0 {
		return threadEndRecord{}, fmt.Errorf("%w: invalid thread tombstone", ErrInvalidRecord)
	}
	return rec, nil
}

// MarkEnded writes the permanent tombstone for (issuer, at) once. A repeated
// command is Stale and leaves the first tombstone unchanged; an undecodable
// existing value fails closed.
func (s *Store) MarkEnded(ctx context.Context, issuer tenancy.IssuerKey, at string, endedAt time.Time) (Result, error) {
	key, err := EndKey(issuer, at)
	if err != nil {
		return "", err
	}
	if endedAt.IsZero() || endedAt.Unix() <= 0 {
		return "", errors.New("appcontrols: ended_at is required")
	}
	raw, err := json.Marshal(threadEndRecord{EndedAt: endedAt.Unix()})
	if err != nil {
		return "", fmt.Errorf("appcontrols: encode thread tombstone: %w", err)
	}
	if s.ends == nil {
		return "", errors.New("appcontrols: threadends store is not configured")
	}
	if _, err := s.ends.Create(ctx, key, raw); err == nil {
		return Applied, nil
	} else if !errors.Is(err, jetstream.ErrKeyExists) {
		return "", fmt.Errorf("appcontrols: write thread tombstone: %w", err)
	}
	entry, err := s.ends.Get(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) {
		return Stale, nil
	}
	if err != nil {
		return "", fmt.Errorf("appcontrols: read thread tombstone: %w", err)
	}
	if _, err := decodeThreadEnd(entry.Value()); err != nil {
		return "", err
	}
	return Stale, nil
}

// Ended is the authoritative read of a thread's permanent tombstone. A missing
// key answers false; an undecodable value is an error and fails closed.
func (s *Store) Ended(ctx context.Context, issuer tenancy.IssuerKey, at string) (bool, error) {
	key, err := EndKey(issuer, at)
	if err != nil {
		return false, err
	}
	if s.ends == nil {
		return false, errors.New("appcontrols: threadends store is not configured")
	}
	entry, err := s.ends.Get(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("appcontrols: read thread tombstone: %w", err)
	}
	if _, err := decodeThreadEnd(entry.Value()); err != nil {
		return false, err
	}
	return true, nil
}
