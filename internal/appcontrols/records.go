// Package appcontrols stores the app-signed stop and resume records in the
// controls KV bucket and evaluates them for a run.
//
// A stop target has exactly one record, written only through one compare-and-
// swap on the KV revision; a resume updates that record to state "resumed"
// rather than deleting it. Ordering is by the record's Seq: a command is
// applied only when its Seq is strictly greater than the stored one, so a late
// or re-signed old command can never undo a newer decision. An equal Seq is a
// Repeat: it changes no record, but lets the caller finish idempotent steps.
//
// Records live under "app.<tenant key>.<kind>.<name>.<hash|_>.<space|_>",
// separate from an operator's switches in the same bucket. Every segment is
// escaped, and an absent optional part is the single token "_". A raw tenant,
// thread, run or person id never becomes an address directly: the tenant key
// is derived from the verified issuer and tenant, and a thread is addressed by
// its internal derived id.
package appcontrols

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

const (
	// StateStopped is a target's stop in force (until resumed or its timed end).
	StateStopped = "stopped"
	// StateResumed is a target whose app stop has been lifted.
	StateResumed = "resumed"

	appPrefix       = "app."
	appCancelPrefix = "appcancel."
	maxDuration     = 2592000
	maxReasonRunes  = 200
	maxCASRetries   = 32
)

// Result is the disposition of an app control command.
type Result string

const (
	// Applied means the command was newer than the stored record and written.
	Applied Result = "applied"
	// Stale means the command's Seq was lower than the stored one.
	Stale Result = "stale"
	// Repeat is the answer for a command whose Seq equals the stored record's:
	// the same command again (a retry, or the same seq re-signed). No new
	// decision is written, although an equal retry may restore deleted ordering
	// history; the caller redoes its remaining, idempotent steps and answers
	// Stale outward. It is never sent to a client.
	Repeat Result = "repeat"
)

// ErrConflict is returned when the compare-and-swap retry budget is exhausted.
var ErrConflict = errors.New("appcontrols: revision conflict")

// ErrInvalidRecord is returned when a stored control record cannot be decoded
// or fails validation. It is permanent and must not be retried.
var ErrInvalidRecord = errors.New("appcontrols: invalid record")

// Record is the one durable record per stop target.
type Record struct {
	Seq             uint64 `json:"seq"`
	State           string `json:"state"`
	Decided         int64  `json:"decided"`
	DurationSeconds int64  `json:"duration_seconds"`
	// ReasonPresent mirrors whether the command carried a reason; the reason
	// itself is kept so a stopped run can show it as untrusted text.
	ReasonPresent bool   `json:"reason_present"`
	Reason        string `json:"reason,omitempty"`
	Version       int    `json:"version"`
}

// Store owns the app-control records inside the controls KV bucket and the
// permanent end_thread tombstones inside the threadends bucket.
type Store struct {
	// kv is the controls bucket: the app stop and resume records (app.…),
	// which only the API gateway writes.
	kv jetstream.KeyValue
	// cancels is the app_cancels bucket: the cancel_run records
	// (appcancel.…) the runtime's AppControl/Cancel writes.
	cancels jetstream.KeyValue
	ends    jetstream.KeyValue
}

// bucketFor is the bucket that holds key: app_cancels for an appcancel
// record, controls for everything else.
func (s *Store) bucketFor(key string) jetstream.KeyValue {
	if strings.HasPrefix(key, appCancelPrefix) {
		return s.cancels
	}
	return s.kv
}

// recordHook is an unexported test seam called after the read and before the
// write of one CAS attempt, so a test can interleave two stores deterministically.
var recordHook func(seq uint64)

// Open opens the controls, app_cancels and thread-ends KV buckets. They are
// created by the shared NATS topology (natsx.EnsureStreams) and never carry a
// MaxAge: expiry is a field in the record, checked on read.
func Open(ctx context.Context, js jetstream.JetStream) (*Store, error) {
	if js == nil {
		return nil, errors.New("appcontrols: jetstream is required")
	}
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		return nil, fmt.Errorf("appcontrols: open %s: %w", natsx.KVControls, err)
	}
	cancels, err := js.KeyValue(ctx, natsx.KVAppCancels)
	if err != nil {
		return nil, fmt.Errorf("appcontrols: open %s: %w", natsx.KVAppCancels, err)
	}
	ends, err := js.KeyValue(ctx, natsx.KVThreadEnds)
	if err != nil {
		return nil, fmt.Errorf("appcontrols: open %s: %w", natsx.KVThreadEnds, err)
	}
	return &Store{kv: kv, cancels: cancels, ends: ends}, nil
}

// StopKey builds the KV key of one stop target:
// app.<tenant key>.<kind>.<name>.<hash|_>.<space|_>. Each present segment is
// escaped with the controls bucket's reversible escape, and an absent optional
// segment is "_". A tenant target has all three optional segments absent.
func StopKey(tk tenancy.Key, kind, name, hash, space string) string {
	seg := func(s string) string {
		if s == "" {
			return "_"
		}
		return escapeSegment(s)
	}
	return appPrefix + tk.String() + "." + kind + "." +
		seg(name) + "." + seg(hash) + "." + seg(space)
}

// DecodeRecord decodes and validates one stored app stop record. A malformed
// or incomplete record is an error: readers treat it as a fail-closed stop of
// the tenant.
func DecodeRecord(raw []byte) (Record, error) {
	var rec Record
	if err := json.Unmarshal(raw, &rec); err != nil {
		return Record{}, fmt.Errorf("appcontrols: decode record: %w", err)
	}
	if rec.Seq == 0 || rec.Decided <= 0 || rec.Version < 1 ||
		(rec.State != StateStopped && rec.State != StateResumed) ||
		rec.DurationSeconds < 0 || rec.DurationSeconds > maxDuration ||
		!utf8.ValidString(rec.Reason) || utf8.RuneCountInString(rec.Reason) > maxReasonRunes {
		return Record{}, errors.New("appcontrols: invalid record")
	}
	return rec, nil
}

// TenantKeyOfKey returns the tenant key of an app or appcancel record key.
func TenantKeyOfKey(key string) (tenancy.Key, bool) {
	var rest string
	switch {
	case strings.HasPrefix(key, appPrefix):
		rest = strings.TrimPrefix(key, appPrefix)
	case strings.HasPrefix(key, appCancelPrefix):
		rest = strings.TrimPrefix(key, appCancelPrefix)
	default:
		return tenancy.Key{}, false
	}
	seg, _, _ := strings.Cut(rest, ".")
	tk, err := tenancy.ParseKey(seg)
	if err != nil {
		return tenancy.Key{}, false
	}
	return tk, true
}

// ValidateStopKeyShape reports whether key is exactly the six-segment shape
// StopKey produces for a supported target kind.
func ValidateStopKeyShape(key string) bool {
	parts := strings.Split(key, ".")
	if len(parts) != 6 || parts[0] != "app" {
		return false
	}
	if _, err := tenancy.ParseKey(parts[1]); err != nil {
		return false
	}
	switch parts[2] {
	case "thread", "run", "space", "skill", "tool", "tenant":
	default:
		return false
	}
	for _, p := range parts[3:] {
		if p == "" {
			return false
		}
	}
	return true
}

// ParseStopKey is the inverse of StopKey: it returns the tenant key and the
// target's unescaped kind, name, hash and space. The absent marker "_" decodes
// to the empty string.
func ParseStopKey(key string) (tk tenancy.Key, kind, name, hash, space string, ok bool) {
	if !ValidateStopKeyShape(key) {
		return tenancy.Key{}, "", "", "", "", false
	}
	parts := strings.Split(key, ".")
	tk, err := tenancy.ParseKey(parts[1])
	if err != nil {
		return tenancy.Key{}, "", "", "", "", false
	}
	decode := func(seg string) (string, bool) {
		if seg == "_" {
			return "", true
		}
		s, err := unescapeSegment(seg)
		return s, err == nil
	}
	name, ok = decode(parts[3])
	if !ok {
		return tenancy.Key{}, "", "", "", "", false
	}
	hash, ok = decode(parts[4])
	if !ok {
		return tenancy.Key{}, "", "", "", "", false
	}
	space, ok = decode(parts[5])
	if !ok {
		return tenancy.Key{}, "", "", "", "", false
	}
	return tk, parts[2], name, hash, space, true
}

func checkTenantKey(tk tenancy.Key) error {
	if tk.IsZero() {
		return fmt.Errorf("appcontrols: tenant key: %w", tenancy.ErrInvalidKey)
	}
	if _, err := tenancy.ParseKey(tk.String()); err != nil {
		return fmt.Errorf("appcontrols: tenant key: %w", err)
	}
	return nil
}

// StopKeyForCommand returns the exact appcontrols record key cmd targets.
// Thread targets are converted to their issuer-scoped internal thread ids.
func StopKeyForCommand(tk tenancy.Key, cmd appauth.ControlCommand) (string, error) {
	t := cmd.Target
	switch t.Kind {
	case "thread":
		if !appauth.ValidThreadID(t.ID) {
			return "", fmt.Errorf("appcontrols: thread: %w", natsx.ErrInvalidID)
		}
		name := appauth.InternalThreadID(cmd.Iss, t.ID)
		if !natsx.ValidID(name) {
			return "", fmt.Errorf("appcontrols: thread: %w", natsx.ErrInvalidID)
		}
		// Space on a thread or run target is a check the gateway applies
		// against the thread's current settings, never part of the key: the
		// stop must survive the thread moving or clearing its space (§10).
		return StopKey(tk, "thread", name, "", ""), nil
	case "run":
		if !natsx.ValidID(t.ID) {
			return "", fmt.Errorf("appcontrols: run: %w", natsx.ErrInvalidID)
		}
		return StopKey(tk, "run", t.ID, "", ""), nil
	case "space":
		if t.ID == "" {
			return "", fmt.Errorf("appcontrols: space: %w", natsx.ErrInvalidID)
		}
		return StopKey(tk, "space", t.ID, "", ""), nil
	case "skill":
		if t.Name == "" {
			return "", errors.New("appcontrols: skill name is required")
		}
		return StopKey(tk, "skill", t.Name, t.Hash, t.Space), nil
	case "tool":
		if t.Name == "" {
			return "", errors.New("appcontrols: tool name is required")
		}
		return StopKey(tk, "tool", t.Name, "", t.Space), nil
	case "tenant":
		return StopKey(tk, "tenant", "", "", ""), nil
	default:
		return "", fmt.Errorf("appcontrols: unsupported target kind %q", t.Kind)
	}
}

// ApplyStop applies one app stop or resume command with one CAS on the record's
// KV revision. A lower Seq is Stale; an equal Seq is Repeat. Neither writes a
// new decision, but either may restore a deleted record's ordering history.
// Resume updates the record's state to "resumed". Applied returns the record
// just written and Repeat returns the governing stored record, including the
// restored tombstone after deletion; Stale returns a zero Record.
func (s *Store) ApplyStop(ctx context.Context, tk tenancy.Key, cmd appauth.ControlCommand, now time.Time) (Result, Record, error) {
	if err := checkTenantKey(tk); err != nil {
		return "", Record{}, err
	}
	if cmd.Action != "stop" && cmd.Action != "resume" {
		return "", Record{}, fmt.Errorf("appcontrols: unsupported action %q", cmd.Action)
	}
	if cmd.Seq == 0 {
		return "", Record{}, errors.New("appcontrols: seq must be positive")
	}
	if cmd.Decided <= 0 {
		return "", Record{}, errors.New("appcontrols: decided is required")
	}
	if time.Unix(cmd.Decided, 0).After(now.Add(appauth.Leeway)) {
		return "", Record{}, errors.New("appcontrols: decided is in the future")
	}
	if cmd.DurationSeconds < 0 || cmd.DurationSeconds > maxDuration {
		return "", Record{}, errors.New("appcontrols: duration out of range")
	}
	if !utf8.ValidString(cmd.Reason) || utf8.RuneCountInString(cmd.Reason) > maxReasonRunes {
		return "", Record{}, errors.New("appcontrols: reason is too long")
	}
	if cmd.Action == "stop" && cmd.Reason == "" {
		return "", Record{}, errors.New("appcontrols: stop reason is required")
	}
	key, err := StopKeyForCommand(tk, cmd)
	if err != nil {
		return "", Record{}, err
	}

	next := Record{
		Seq:             cmd.Seq,
		State:           StateResumed,
		Decided:         cmd.Decided,
		DurationSeconds: 0,
		Version:         1,
	}
	if cmd.Action == "stop" {
		next.State = StateStopped
		next.DurationSeconds = cmd.DurationSeconds
		next.ReasonPresent = cmd.Reason != ""
		next.Reason = cmd.Reason
	}

	for range maxCASRetries {
		entry, getErr := s.kv.Get(ctx, key)
		found := true
		var rev uint64
		switch {
		case errors.Is(getErr, jetstream.ErrKeyNotFound), errors.Is(getErr, jetstream.ErrKeyDeleted):
			found = false
			prior, markerRev, deleted, histErr := s.deletedPriorRecord(ctx, key)
			if histErr != nil {
				if errors.Is(histErr, errReadAgain) {
					continue
				}
				return "", Record{}, histErr
			}
			if deleted {
				if prior.Seq >= cmd.Seq {
					// Restore a tombstone holding the last seq so a later
					// command still orders against it, then report Repeat
					// for an equal seq and Stale for a lower seq.
					tombstone := Record{
						Seq:     prior.Seq,
						State:   StateResumed,
						Decided: prior.Decided,
						Version: prior.Version,
					}
					raw, encErr := json.Marshal(tombstone)
					if encErr != nil {
						return "", Record{}, fmt.Errorf("appcontrols: encode tombstone: %w", encErr)
					}
					if recordHook != nil {
						recordHook(cmd.Seq)
					}
					if _, err := s.kv.Update(ctx, key, raw, markerRev); err != nil {
						if errors.Is(err, jetstream.ErrKeyExists) {
							continue
						}
						return "", Record{}, fmt.Errorf("appcontrols: restore tombstone: %w", err)
					}
					if prior.Seq == cmd.Seq {
						return Repeat, tombstone, nil
					}
					return Stale, Record{}, nil
				}
				next.Version = prior.Version + 1
			}
		case getErr != nil:
			return "", Record{}, fmt.Errorf("appcontrols: read record: %w", getErr)
		default:
			rev = entry.Revision()
			cur, decErr := DecodeRecord(entry.Value())
			if decErr != nil {
				return "", Record{}, decErr
			}
			if cur.Seq == cmd.Seq {
				return Repeat, cur, nil
			}
			if cur.Seq > cmd.Seq {
				return Stale, Record{}, nil
			}
			next.Version = cur.Version + 1
		}
		if recordHook != nil {
			recordHook(cmd.Seq)
		}
		raw, encErr := json.Marshal(next)
		if encErr != nil {
			return "", Record{}, fmt.Errorf("appcontrols: encode record: %w", encErr)
		}
		if found {
			_, err = s.kv.Update(ctx, key, raw, rev)
		} else {
			_, err = s.kv.Create(ctx, key, raw)
		}
		if err == nil {
			return Applied, next, nil
		}
		if !errors.Is(err, jetstream.ErrKeyExists) {
			return "", Record{}, fmt.Errorf("appcontrols: write record: %w", err)
		}
	}
	return "", Record{}, ErrConflict
}

// errReadAgain makes ApplyStop retry when a concurrent write changed a deleted
// key's history between the read and the delete-marker inspection.
var errReadAgain = errors.New("appcontrols: read again")

// deletedPriorRecord reads the last stored record from history when key's
// latest entry is a delete marker. It returns the record, the revision of the
// delete marker to replace, and whether a prior record was found.
func (s *Store) deletedPriorRecord(ctx context.Context, key string) (Record, uint64, bool, error) {
	entries, err := s.kv.History(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) {
		return Record{}, 0, false, nil
	}
	if err != nil {
		return Record{}, 0, false, fmt.Errorf("appcontrols: read record history: %w", err)
	}
	if len(entries) == 0 {
		return Record{}, 0, false, nil
	}
	last := entries[len(entries)-1]
	if last.Operation() == jetstream.KeyValuePut {
		// A write raced with the Get; retry so the latest value is read.
		return Record{}, 0, false, errReadAgain
	}
	if last.Operation() != jetstream.KeyValueDelete && last.Operation() != jetstream.KeyValuePurge {
		return Record{}, 0, false, nil
	}
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].Operation() != jetstream.KeyValuePut {
			continue
		}
		rec, decErr := DecodeRecord(entries[i].Value())
		if decErr != nil {
			return Record{}, 0, false, decErr
		}
		return rec, last.Revision(), true, nil
	}
	if last.Operation() == jetstream.KeyValuePurge {
		// A manual purge removed the history: there is no seq to order
		// against, so the write is refused rather than resetting the sequence.
		return Record{}, 0, false, ErrPurged
	}
	return Record{}, 0, false, nil
}

const hexDigits = "0123456789abcdef"

// escapeSegment turns any byte outside [A-Za-z0-9-] into "_xHH" (lowercase
// hex). Underscore is escaped too, so the absent marker "_" can never collide
// with a literal value.
func escapeSegment(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
			continue
		}
		b.WriteString("_x")
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0x0f])
	}
	return b.String()
}

// unescapeSegment is the inverse of escapeSegment. It refuses anything that is
// not a sequence of plain [A-Za-z0-9-] bytes and _xHH escapes.
func unescapeSegment(s string) (string, error) {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
			continue
		}
		if c != '_' || i+3 >= len(s) || s[i+1] != 'x' {
			return "", errors.New("appcontrols: malformed escaped segment")
		}
		hi, ok1 := hexValue(s[i+2])
		lo, ok2 := hexValue(s[i+3])
		if !ok1 || !ok2 {
			return "", errors.New("appcontrols: malformed escaped segment")
		}
		b.WriteByte(hi<<4 | lo)
		i += 3
	}
	return b.String(), nil
}

func hexValue(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	default:
		return 0, false
	}
}
