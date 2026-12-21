package appcontrols

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

const (
	// CancelWindow is the fixed window an mjti stays cancelled: the message
	// token's maximum life (900 s) plus the maximum run life and hold
	// (604800 s each) plus a 60 s margin. It is independent of thread settings.
	CancelWindow = (900 + 604800 + 60) * time.Second

	// StateCancelled is the state of an app cancel record.
	StateCancelled = "cancelled"

	cancelWindowSeconds = int64(CancelWindow / time.Second)
)

// ErrPurged is returned when a record's newest history entry is a purge marker
// with no prior value to order against. A write is refused rather than letting
// an older seq look new.
var ErrPurged = errors.New("appcontrols: record was purged without history")

// cancelRecord is the one durable record per cancelled (tenant key, thread, mjti).
type cancelRecord struct {
	Seq     uint64 `json:"seq"`
	State   string `json:"state"`
	Decided int64  `json:"decided"`
	Until   int64  `json:"until"`
}

func decodeCancelRecord(raw []byte) (cancelRecord, error) {
	var rec cancelRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return cancelRecord{}, fmt.Errorf("%w: decode cancel record: %w", ErrInvalidRecord, err)
	}
	if rec.Seq == 0 || rec.State != StateCancelled || rec.Decided <= 0 ||
		rec.Until <= rec.Decided || rec.Until > rec.Decided+cancelWindowSeconds {
		return cancelRecord{}, fmt.Errorf("%w: invalid cancel record", ErrInvalidRecord)
	}
	return rec, nil
}

// CancelKey builds the KV key of one cancelled message:
// appcancel.<tenant key>.<thread>.<mjti>. A segment that is already a valid
// NATS id is kept verbatim; any other contract id is escaped so the shape
// remains three dot-separated segments.
func CancelKey(tk tenancy.Key, at, mjti string) string {
	return appCancelPrefix + tk.String() + "." + cancelKeySegment(at) + "." + cancelKeySegment(mjti)
}

func cancelKeySegment(s string) string {
	if natsx.ValidID(s) {
		return s
	}
	return escapeSegment(s)
}

// validCancelKeySegment accepts either a raw natsx id or an escaped segment
// produced by CancelKey.
func validCancelKeySegment(s string) bool {
	if s == "" {
		return false
	}
	if natsx.ValidID(s) {
		return true
	}
	decoded, err := unescapeSegment(s)
	return err == nil && decoded != ""
}

// ApplyCancel writes one app cancel_run command with one CAS on the record's
// KV revision. A command whose Seq equals the stored one is a Repeat (nothing
// is written; the caller finishes the steps a failed first try left undone); a
// lower Seq is Stale. A record already swept after its window answers Stale
// for an equal Seq too. The record is separate from stop/resume records.
func (s *Store) ApplyCancel(ctx context.Context, tk tenancy.Key, at string, cmd appauth.ControlCommand, now time.Time) (Result, error) {
	if err := checkTenantKey(tk); err != nil {
		return "", err
	}
	if cmd.Action != "cancel_run" {
		return "", fmt.Errorf("appcontrols: unsupported action %q", cmd.Action)
	}
	if cmd.Target.Kind != "thread" {
		return "", errors.New("appcontrols: cancel_run target must be a thread")
	}
	if at == "" {
		return "", errors.New("appcontrols: cancel thread is required")
	}
	if cmd.Target.MJTI == "" {
		return "", errors.New("appcontrols: cancel mjti is required")
	}
	if !utf8.ValidString(cmd.Target.MJTI) {
		return "", errors.New("appcontrols: cancel mjti is invalid")
	}
	if cmd.Seq == 0 {
		return "", errors.New("appcontrols: seq must be positive")
	}
	if cmd.Decided <= 0 {
		return "", errors.New("appcontrols: decided is required")
	}
	if time.Unix(cmd.Decided, 0).After(now.Add(appauth.Leeway)) {
		return "", errors.New("appcontrols: decided is in the future")
	}

	key := CancelKey(tk, at, cmd.Target.MJTI)
	next := cancelRecord{
		Seq:     cmd.Seq,
		State:   StateCancelled,
		Decided: cmd.Decided,
		Until:   cmd.Decided + cancelWindowSeconds,
	}

	for range maxCASRetries {
		entry, getErr := s.cancels.Get(ctx, key)
		create := false
		var rev uint64
		switch {
		case errors.Is(getErr, jetstream.ErrKeyNotFound), errors.Is(getErr, jetstream.ErrKeyDeleted):
			prior, markerRev, deleted, histErr := s.deletedPriorCancelRecord(ctx, key)
			if histErr != nil {
				if errors.Is(histErr, errReadAgain) {
					continue
				}
				return "", histErr
			}
			if !deleted {
				create = true
				break
			}
			if prior.Seq >= cmd.Seq {
				raw, encErr := json.Marshal(prior)
				if encErr != nil {
					return "", fmt.Errorf("appcontrols: encode cancel tombstone: %w", encErr)
				}
				if recordHook != nil {
					recordHook(cmd.Seq)
				}
				if _, err := s.cancels.Update(ctx, key, raw, markerRev); err != nil {
					if errors.Is(err, jetstream.ErrKeyExists) {
						continue
					}
					return "", fmt.Errorf("appcontrols: restore cancel tombstone: %w", err)
				}
				return Stale, nil
			}
			rev = markerRev
		case getErr != nil:
			return "", fmt.Errorf("appcontrols: read cancel record: %w", getErr)
		default:
			rev = entry.Revision()
			cur, decErr := decodeCancelRecord(entry.Value())
			if decErr != nil {
				return "", decErr
			}
			if cur.Seq > cmd.Seq {
				return Stale, nil
			}
			if cur.Seq == cmd.Seq {
				return Repeat, nil
			}
		}
		if recordHook != nil {
			recordHook(cmd.Seq)
		}
		raw, encErr := json.Marshal(next)
		if encErr != nil {
			return "", fmt.Errorf("appcontrols: encode cancel record: %w", encErr)
		}
		var writeErr error
		if create {
			_, writeErr = s.cancels.Create(ctx, key, raw)
		} else {
			_, writeErr = s.cancels.Update(ctx, key, raw, rev)
		}
		if writeErr == nil {
			return Applied, nil
		}
		if !errors.Is(writeErr, jetstream.ErrKeyExists) {
			return "", fmt.Errorf("appcontrols: write cancel record: %w", writeErr)
		}
	}
	return "", ErrConflict
}

// PeekCancel answers, without writing, how ApplyCancel would see cmd against
// the live record: Repeat for an equal seq, Stale otherwise (a lower or higher
// seq, or no live record). A caller that will not record a new cancel (the run
// already ended) uses it to tell the same command's retry from anything else.
func (s *Store) PeekCancel(ctx context.Context, tk tenancy.Key, at string, cmd appauth.ControlCommand) (Result, error) {
	if err := checkTenantKey(tk); err != nil {
		return "", err
	}
	if at == "" || cmd.Target.MJTI == "" || cmd.Seq == 0 {
		return "", errors.New("appcontrols: cancel thread, mjti and seq are required")
	}
	entry, err := s.cancels.Get(ctx, CancelKey(tk, at, cmd.Target.MJTI))
	if errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) {
		return Stale, nil
	}
	if err != nil {
		return "", fmt.Errorf("appcontrols: read cancel record: %w", err)
	}
	cur, err := decodeCancelRecord(entry.Value())
	if err != nil {
		return "", err
	}
	if cur.Seq == cmd.Seq {
		return Repeat, nil
	}
	return Stale, nil
}

// deletedPriorCancelRecord reads the last stored cancel record from history
// when key's latest entry is a delete or purge marker.
func (s *Store) deletedPriorCancelRecord(ctx context.Context, key string) (cancelRecord, uint64, bool, error) {
	entries, err := s.cancels.History(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) {
		return cancelRecord{}, 0, false, nil
	}
	if err != nil {
		return cancelRecord{}, 0, false, fmt.Errorf("appcontrols: read cancel history: %w", err)
	}
	if len(entries) == 0 {
		return cancelRecord{}, 0, false, nil
	}
	last := entries[len(entries)-1]
	if last.Operation() == jetstream.KeyValuePut {
		return cancelRecord{}, 0, false, errReadAgain
	}
	if last.Operation() != jetstream.KeyValueDelete && last.Operation() != jetstream.KeyValuePurge {
		return cancelRecord{}, 0, false, nil
	}
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].Operation() != jetstream.KeyValuePut {
			continue
		}
		rec, decErr := decodeCancelRecord(entries[i].Value())
		if decErr != nil {
			return cancelRecord{}, 0, false, decErr
		}
		return rec, last.Revision(), true, nil
	}
	if last.Operation() == jetstream.KeyValuePurge {
		return cancelRecord{}, 0, false, ErrPurged
	}
	return cancelRecord{}, 0, false, nil
}

// Cancelled is the authoritative read of whether (tk, at, mjti) is cancelled at
// now. A missing or expired record answers false; a store error or undecodable
// record is returned as an error and is never treated as cancelled.
func (s *Store) Cancelled(ctx context.Context, tk tenancy.Key, at, mjti string, now time.Time) (bool, error) {
	if err := checkTenantKey(tk); err != nil {
		return false, err
	}
	if at == "" || mjti == "" {
		return false, errors.New("appcontrols: cancel thread and mjti are required")
	}
	key := CancelKey(tk, at, mjti)
	entry, err := s.cancels.Get(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("appcontrols: read cancel record: %w", err)
	}
	rec, err := decodeCancelRecord(entry.Value())
	if err != nil {
		return false, err
	}
	if now.Unix() >= rec.Until {
		return false, nil
	}
	return true, nil
}

// SweepCancels removes expired cancel records. Malformed records are left in
// place so readers keep failing closed on them.
func (s *Store) SweepCancels(ctx context.Context, now time.Time) (int, error) {
	lister, err := s.cancels.ListKeysFiltered(ctx, appCancelPrefix+">")
	if errors.Is(err, jetstream.ErrNoKeysFound) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("appcontrols: list cancel records: %w", err)
	}
	var keys []string
	for key := range lister.Keys() {
		if !ValidateCancelKeyShape(key) {
			continue
		}
		keys = append(keys, key)
	}
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("appcontrols: list cancel records: %w", err)
	}
	removed := 0
	for _, key := range keys {
		entry, getErr := s.cancels.Get(ctx, key)
		if errors.Is(getErr, jetstream.ErrKeyNotFound) || errors.Is(getErr, jetstream.ErrKeyDeleted) {
			continue
		}
		if getErr != nil {
			return removed, fmt.Errorf("appcontrols: read cancel record: %w", getErr)
		}
		rec, decErr := decodeCancelRecord(entry.Value())
		if decErr != nil {
			continue
		}
		if now.Unix() < rec.Until {
			continue
		}
		if err := s.cancels.Delete(ctx, key); err != nil &&
			!errors.Is(err, jetstream.ErrKeyNotFound) &&
			!errors.Is(err, jetstream.ErrKeyDeleted) {
			return removed, fmt.Errorf("appcontrols: delete expired cancel: %w", err)
		}
		removed++
	}
	return removed, nil
}
