// Package runrecord stores the durable record of one run: which tenant key and
// issuer key own it, its thread and message binding, and its lifecycle state.
//
// The record is the gateway's fail-closed ownership source for signed
// approvals and controls: a missing or undecodable record refuses the command.
// The tenant key and the internal thread id are the only addresses used; raw
// tenant, thread and person ids never become KV keys. Every identifier that
// reaches a NATS KV key passes natsx.ValidID first.
package runrecord

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

const (
	// BucketRuns is the KV bucket holding run records.
	BucketRuns = "runs"
	// Retention is the buckets' MaxAge: maximum run life (7 days) + maximum
	// hold (7 days) + one day of margin (R2-7).
	Retention = (604800 + 604800 + 86400) * time.Second

	// StateRunning is a run that is executing.
	StateRunning = "running"
	// StateFinished is a run that ended normally or failed.
	StateFinished = "finished"
	// StateHeld is a run waiting for a held approval.
	StateHeld = "held"
	// StateCancelled is a run that ended because it was cancelled.
	StateCancelled = "cancelled"

	mjtiPrefix = "appmjti."
)

// Errors returned for refused lookups.
var (
	ErrNotFound = errors.New("runrecord: not found")
	ErrConflict = errors.New("runrecord: revision conflict")
	// ErrInvalidRecord is returned when a stored run record cannot be decoded
	// or does not carry valid keys, ids or identifiers. It is permanent: the
	// reader fails closed instead of treating the record as a transient error.
	ErrInvalidRecord = errors.New("runrecord: invalid record")
)

// Record is one run's durable identity and state.
type Record struct {
	TenantKey tenancy.Key       `json:"tenant_key"`
	IssuerKey tenancy.IssuerKey `json:"issuer_key"`
	AT        string            `json:"at"`
	MJTI      string            `json:"mjti"`
	// Space is a start-time copy for audit only. Stop matching reads the
	// thread's current settings, never this value (R4-4).
	Space           string `json:"space,omitempty"`
	State           string `json:"state"`
	PendingApproval string `json:"pending_approval,omitempty"`
	// MaxEnd is the run's maximum end (§2.9) in Unix seconds, from the message
	// token's iat and the started settings' max_run_seconds; zero on a record
	// written before it was recorded.
	MaxEnd int64 `json:"max_end,omitempty"`
	// HeldUntil is a held run's held_until in Unix seconds; zero otherwise.
	// With MaxEnd it gives the signal cutoff max(MaxEnd, HeldUntil) + 24 h
	// (§2.9, §17) and GetRunStatus's held_until.
	HeldUntil int64 `json:"held_until,omitempty"`
	// StopReason is the reason of the run_stopped (§17) the run emitted,
	// written in the same CAS as the state. It is always set on cancelled
	// (SetCancelled: the canceller's reason; a replay that re-enqueues
	// run_stopped uses it, never its own), and on finished when the run was
	// stopped (SetFinished). It is empty on a normal finish, on running and
	// held, and on a record written before it was recorded.
	StopReason string `json:"stop_reason,omitempty"`
	// Abandoned marks a run the stuck-run sweep ended (SetAbandoned) because
	// its own invocation could not: finished with failed. A replay of that
	// invocation reads it and ends without doing work.
	Abandoned bool `json:"abandoned,omitempty"`
	// Started is when the run started, in Unix seconds: metadata for the
	// stuck-work gauges. Zero on a record written before it was recorded.
	Started int64 `json:"started,omitempty"`
	// HeldSince is when the run moved to held, in Unix seconds: metadata for
	// the held-runs gauge, so a later write to the record does not reset the
	// time held. Zero unless held.
	HeldSince int64 `json:"held_since,omitempty"`
}

// wireRecord is the JSON shape stored in KV. tenancy.IssuerKey has no JSON
// codec of its own; the wire form keeps its opaque string and validates it on
// read.
type wireRecord struct {
	TenantKey       string `json:"tenant_key"`
	IssuerKey       string `json:"issuer_key"`
	AT              string `json:"at"`
	MJTI            string `json:"mjti"`
	Space           string `json:"space,omitempty"`
	State           string `json:"state"`
	PendingApproval string `json:"pending_approval,omitempty"`
	MaxEnd          int64  `json:"max_end,omitempty"`
	HeldUntil       int64  `json:"held_until,omitempty"`
	StopReason      string `json:"stop_reason,omitempty"`
	Abandoned       bool   `json:"abandoned,omitempty"`
	Started         int64  `json:"started,omitempty"`
	HeldSince       int64  `json:"held_since,omitempty"`
}

// Store owns the runs bucket and its mjti index.
type Store struct {
	js   jetstream.JetStream
	kv   jetstream.KeyValue
	live jetstream.KeyValue
}

// Open opens (creating on first use) the runs KV bucket with the retention
// bound.
func Open(ctx context.Context, js jetstream.JetStream) (*Store, error) {
	if js == nil {
		return nil, errors.New("runrecord: jetstream is required")
	}
	kv, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   BucketRuns,
		TTL:      Retention,
		History:  1,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	})
	if err != nil {
		return nil, fmt.Errorf("runrecord: open %s: %w", BucketRuns, err)
	}
	live, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   BucketRunsLive,
		TTL:      Retention,
		History:  1,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	})
	if err != nil {
		return nil, fmt.Errorf("runrecord: open %s: %w", BucketRunsLive, err)
	}
	return &Store{js: js, kv: kv, live: live}, nil
}

// Key returns the KV key of one run record inside its tenant key.
func Key(tk tenancy.Key, run string) (string, error) {
	if err := checkTenantKey(tk); err != nil {
		return "", err
	}
	if !natsx.ValidID(run) {
		return "", fmt.Errorf("runrecord: run: %w", natsx.ErrInvalidID)
	}
	return tk.String() + "." + run, nil
}

// MJTIKey returns the KV key of the mjti-to-run index entry.
func MJTIKey(tk tenancy.Key, at, mjti string) (string, error) {
	if err := checkTenantKey(tk); err != nil {
		return "", err
	}
	if !natsx.ValidID(at) {
		return "", fmt.Errorf("runrecord: thread: %w", natsx.ErrInvalidID)
	}
	if !natsx.ValidID(mjti) {
		return "", fmt.Errorf("runrecord: mjti: %w", natsx.ErrInvalidID)
	}
	return mjtiPrefix + tk.String() + "." + at + "." + mjti, nil
}

func checkTenantKey(tk tenancy.Key) error {
	if tk.IsZero() {
		return fmt.Errorf("runrecord: tenant key: %w", tenancy.ErrInvalidKey)
	}
	if _, err := tenancy.ParseKey(tk.String()); err != nil {
		return fmt.Errorf("runrecord: tenant key: %w", err)
	}
	return nil
}

// Put writes rec at its run's key. A retry of the same write overwrites the
// record with the same value.
func (s *Store) Put(ctx context.Context, run string, rec Record) error {
	if err := validateRecord(rec); err != nil {
		return err
	}
	if rec.State == StateCancelled && rec.StopReason == "" {
		// Write-side only: a cancelled record written before reasons were
		// recorded still reads, lists and decodes (no reason is guessed).
		return errors.New("runrecord: a cancelled record needs its stop reason")
	}
	key, err := Key(rec.TenantKey, run)
	if err != nil {
		return err
	}
	raw, err := encodeRecord(rec)
	if err != nil {
		return err
	}
	if _, err := s.kv.Put(ctx, key, raw); err != nil {
		return fmt.Errorf("runrecord: put run: %w", err)
	}
	s.syncLive(ctx, key, rec)
	return nil
}

func validateRecord(rec Record) error {
	if err := checkTenantKey(rec.TenantKey); err != nil {
		return err
	}
	if rec.IssuerKey.IsZero() {
		return fmt.Errorf("runrecord: issuer key: %w", tenancy.ErrInvalidKey)
	}
	if _, err := tenancy.ParseIssuerKey(rec.IssuerKey.String()); err != nil {
		return fmt.Errorf("runrecord: issuer key: %w", err)
	}
	if rec.AT != "" && !natsx.ValidID(rec.AT) {
		return fmt.Errorf("runrecord: thread: %w", natsx.ErrInvalidID)
	}
	if rec.MJTI != "" && !natsx.ValidID(rec.MJTI) {
		return fmt.Errorf("runrecord: mjti: %w", natsx.ErrInvalidID)
	}
	if rec.PendingApproval != "" && !natsx.ValidID(rec.PendingApproval) {
		return fmt.Errorf("runrecord: approval: %w", natsx.ErrInvalidID)
	}
	if rec.MaxEnd < 0 || rec.HeldUntil < 0 || rec.Started < 0 || rec.HeldSince < 0 {
		return fmt.Errorf("runrecord: times: %w", ErrInvalidRecord)
	}
	if rec.StopReason != "" && !validStopReason(rec.StopReason) {
		return errors.New("runrecord: stop reason is invalid")
	}
	return nil
}

// cancelClassReason reports whether reason is one of run_stopped's reasons
// whose outcome is cancelled (§17, Change P-1): such a run is cancelled, never
// finished. runrecord does not import the signal package, so the names are
// spelled here.
func cancelClassReason(reason string) bool {
	switch reason {
	case "stopped_by_app", "thread_ended", "stopped_by_operator":
		return true
	default:
		return false
	}
}

// validStopReason accepts a short lower-case reason name such as
// stopped_by_app. runrecord does not import the signal package; the caller
// passes one of run_stopped's closed reasons.
func validStopReason(reason string) bool {
	if reason == "" || len(reason) > 64 {
		return false
	}
	for _, r := range reason {
		if (r < 'a' || r > 'z') && r != '_' {
			return false
		}
	}
	return true
}

func encodeRecord(rec Record) ([]byte, error) {
	raw, err := json.Marshal(wireRecord{
		TenantKey:       rec.TenantKey.String(),
		IssuerKey:       rec.IssuerKey.String(),
		AT:              rec.AT,
		MJTI:            rec.MJTI,
		Space:           rec.Space,
		State:           rec.State,
		PendingApproval: rec.PendingApproval,
		MaxEnd:          rec.MaxEnd,
		HeldUntil:       rec.HeldUntil,
		StopReason:      rec.StopReason,
		Abandoned:       rec.Abandoned,
		Started:         rec.Started,
		HeldSince:       rec.HeldSince,
	})
	if err != nil {
		return nil, fmt.Errorf("runrecord: encode: %w", err)
	}
	return raw, nil
}

func decodeRecord(raw []byte) (Record, error) {
	var w wireRecord
	if err := json.Unmarshal(raw, &w); err != nil {
		return Record{}, fmt.Errorf("%w: decode: %w", ErrInvalidRecord, err)
	}
	tk, err := tenancy.ParseKey(w.TenantKey)
	if err != nil {
		return Record{}, fmt.Errorf("%w: decode tenant key: %w", ErrInvalidRecord, err)
	}
	ik, err := tenancy.ParseIssuerKey(w.IssuerKey)
	if err != nil {
		return Record{}, fmt.Errorf("%w: decode issuer key: %w", ErrInvalidRecord, err)
	}
	return Record{
		TenantKey:       tk,
		IssuerKey:       ik,
		AT:              w.AT,
		MJTI:            w.MJTI,
		Space:           w.Space,
		State:           w.State,
		PendingApproval: w.PendingApproval,
		MaxEnd:          w.MaxEnd,
		HeldUntil:       w.HeldUntil,
		StopReason:      w.StopReason,
		Abandoned:       w.Abandoned,
		Started:         w.Started,
		HeldSince:       w.HeldSince,
	}, nil
}

// Get reads one run record. A missing key is ErrNotFound.
func (s *Store) Get(ctx context.Context, tk tenancy.Key, run string) (Record, error) {
	key, err := Key(tk, run)
	if err != nil {
		return Record{}, err
	}
	entry, err := s.kv.Get(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) {
		return Record{}, ErrNotFound
	}
	if err != nil {
		return Record{}, fmt.Errorf("runrecord: get run: %w", err)
	}
	return decodeRecord(entry.Value())
}

// getEntry reads a record together with its KV revision for CAS.
func (s *Store) getEntry(ctx context.Context, tk tenancy.Key, run string) (Record, uint64, error) {
	key, err := Key(tk, run)
	if err != nil {
		return Record{}, 0, err
	}
	entry, err := s.kv.Get(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) {
		return Record{}, 0, ErrNotFound
	}
	if err != nil {
		return Record{}, 0, fmt.Errorf("runrecord: get run: %w", err)
	}
	rec, err := decodeRecord(entry.Value())
	if err != nil {
		return Record{}, 0, err
	}
	return rec, entry.Revision(), nil
}

// SetState changes the run's state from one value to another with one CAS on
// the KV revision. It returns false when the record is no longer in the from
// state. A revision conflict is retried a bounded number of times. A move to
// cancelled goes through SetCancelled, which records the stop reason.
func (s *Store) SetState(ctx context.Context, tk tenancy.Key, run, from, to string) (bool, error) {
	if to == StateCancelled {
		return false, errors.New("runrecord: a move to cancelled must record its stop reason (SetCancelled)")
	}
	return s.casState(ctx, tk, run, from, to, "", false)
}

// SetCancelled moves the run from the from state to cancelled and records the
// canceller's run_stopped reason in the same CAS. It returns false when the
// record is no longer in the from state; a lost CAS never changes the reason
// another canceller recorded, and from=cancelled is refused so a recorded
// reason is never rewritten.
func (s *Store) SetCancelled(ctx context.Context, tk tenancy.Key, run, from, reason string) (bool, error) {
	if from == StateCancelled {
		return false, errors.New("runrecord: a cancelled run's stop reason is never rewritten")
	}
	if !validStopReason(reason) {
		return false, errors.New("runrecord: stop reason is invalid")
	}
	// Only the run itself cancels from running, so a cancelled record with
	// this reason is its own retried write.
	return s.casState(ctx, tk, run, from, StateCancelled, reason, from == StateRunning)
}

// SetFinished moves the run from the from state to finished and records
// reason, the reason of the run_stopped the run emitted, in the same CAS. An
// empty reason is a normal finish (no run_stopped). A cancel-class reason
// (stopped_by_app, thread_ended, stopped_by_operator) is refused: such a run is
// cancelled (SetCancelled). It returns false when the
// record is no longer in the from state; a lost CAS never changes a recorded
// reason, and from=finished is refused so a recorded reason is never
// rewritten.
func (s *Store) SetFinished(ctx context.Context, tk tenancy.Key, run, from, reason string) (bool, error) {
	if from == StateFinished {
		return false, errors.New("runrecord: a finished run's stop reason is never rewritten")
	}
	if reason != "" && !validStopReason(reason) {
		return false, errors.New("runrecord: stop reason is invalid")
	}
	if cancelClassReason(reason) {
		return false, errors.New("runrecord: a cancel-class stop reason belongs to a cancelled run (SetCancelled)")
	}
	return s.casState(ctx, tk, run, from, StateFinished, reason, true)
}

// SetAbandoned moves a running run to finished with stop reason failed and
// marks it abandoned, in one CAS. The stuck-run sweep's Abandon uses it for a
// run whose own invocation cannot end it. It returns false when the record is
// no longer running, and refuses (false, changing nothing: no write, no live
// entry change) a running run that is not stuck: one with no maximum end, or
// with now not yet past its maximum end plus grace. The condition is part of
// the CAS, so it is checked against the revision the write replaces.
func (s *Store) SetAbandoned(ctx context.Context, tk tenancy.Key, run string, now time.Time, grace time.Duration) (bool, error) {
	key, err := Key(tk, run)
	if err != nil {
		return false, err
	}
	for range 8 {
		rec, rev, err := s.getEntry(ctx, tk, run)
		if errors.Is(err, ErrNotFound) {
			// No record: nothing to abandon, and no live entry may stay
			// behind it (as ResyncLive does).
			s.syncLive(ctx, key, Record{State: StateFinished})
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if rec.Abandoned {
			// A retried SetAbandoned: its own write already applied; its live
			// delete may not have.
			s.syncLive(ctx, key, rec)
			return true, nil
		}
		if rec.State != StateRunning {
			if !liveState(rec.State) {
				s.syncLive(ctx, key, rec)
			}
			return false, nil
		}
		if !AbandonEligible(rec.MaxEnd, now, grace) {
			return false, nil
		}
		rec.State = StateFinished
		rec.StopReason = "failed"
		rec.Abandoned = true
		raw, err := encodeRecord(rec)
		if err != nil {
			return false, err
		}
		if _, err := s.kv.Update(ctx, key, raw, rev); err != nil {
			if isRevisionConflict(err) {
				continue
			}
			return false, fmt.Errorf("runrecord: update state: %w", err)
		}
		s.syncLive(ctx, key, rec)
		return true, nil
	}
	return false, ErrConflict
}

// AbandonEligible reports whether a running run with maximum end maxEnd (Unix
// seconds) is stuck at now: it has a maximum end and now is past it plus
// grace. The stuck-run sweep picks candidates with it and SetAbandoned checks
// it again inside its CAS.
func AbandonEligible(maxEnd int64, now time.Time, grace time.Duration) bool {
	return maxEnd > 0 && now.After(time.Unix(maxEnd, 0).Add(grace))
}

// casState is SetState's, SetCancelled's and SetFinished's CAS; reason is
// written only with a move to cancelled or a stopped run's move to finished.
//
// With retried set, a record already in exactly the target state (to, the same
// reason, not abandoned) counts as won: it is this caller's own write, applied
// by an attempt whose result was lost (a timeout after the apply, or a crash
// before the step was journaled). Its re-run must still emit what the win
// emits; emitting twice is harmless (fixed signal ids, idempotent calls).
func (s *Store) casState(ctx context.Context, tk tenancy.Key, run, from, to, reason string, retried bool) (bool, error) {
	key, err := Key(tk, run)
	if err != nil {
		return false, err
	}
	for range 8 {
		rec, rev, err := s.getEntry(ctx, tk, run)
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if rec.State != from {
			// A retried step whose first try changed the record may have
			// left the live set behind: a terminal record clears it.
			if !liveState(rec.State) {
				s.syncLive(ctx, key, rec)
			}
			own := retried && rec.State == to && rec.StopReason == reason && !rec.Abandoned
			return own, nil
		}
		rec.State = to
		rec.StopReason = reason
		raw, err := encodeRecord(rec)
		if err != nil {
			return false, err
		}
		if _, err := s.kv.Update(ctx, key, raw, rev); err != nil {
			if isRevisionConflict(err) {
				continue
			}
			return false, fmt.Errorf("runrecord: update state: %w", err)
		}
		s.syncLive(ctx, key, rec)
		return true, nil
	}
	return false, ErrConflict
}

// SetHeld moves a running run to held and records its held_until in the same
// CAS, so a reader never sees a held run without its held_until. It returns
// false when the record is no longer running.
func (s *Store) SetHeld(ctx context.Context, tk tenancy.Key, run string, heldUntil int64) (bool, error) {
	if heldUntil <= 0 {
		return false, fmt.Errorf("runrecord: held_until: %w", ErrInvalidRecord)
	}
	key, err := Key(tk, run)
	if err != nil {
		return false, err
	}
	for range 8 {
		rec, rev, err := s.getEntry(ctx, tk, run)
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if rec.State == StateHeld && rec.HeldUntil == heldUntil {
			s.syncLive(ctx, key, rec)
			return true, nil // a replay of the same hold
		}
		if rec.State != StateRunning {
			if !liveState(rec.State) {
				s.syncLive(ctx, key, rec)
			}
			return false, nil
		}
		rec.State = StateHeld
		rec.HeldUntil = heldUntil
		rec.HeldSince = time.Now().Unix()
		raw, err := encodeRecord(rec)
		if err != nil {
			return false, err
		}
		if _, err := s.kv.Update(ctx, key, raw, rev); err != nil {
			if isRevisionConflict(err) {
				continue
			}
			return false, fmt.Errorf("runrecord: update state: %w", err)
		}
		s.syncLive(ctx, key, rec)
		return true, nil
	}
	return false, ErrConflict
}

// SetPendingApproval records which approval is pending or held on a run. An
// empty approval clears the field.
func (s *Store) SetPendingApproval(ctx context.Context, tk tenancy.Key, run, approval string) error {
	if approval != "" && !natsx.ValidID(approval) {
		return fmt.Errorf("runrecord: approval: %w", natsx.ErrInvalidID)
	}
	key, err := Key(tk, run)
	if err != nil {
		return err
	}
	for range 8 {
		rec, rev, err := s.getEntry(ctx, tk, run)
		if err != nil {
			return err
		}
		rec.PendingApproval = approval
		raw, err := encodeRecord(rec)
		if err != nil {
			return err
		}
		if _, err := s.kv.Update(ctx, key, raw, rev); err != nil {
			if isRevisionConflict(err) {
				continue
			}
			return fmt.Errorf("runrecord: update pending approval: %w", err)
		}
		return nil
	}
	return ErrConflict
}

func isRevisionConflict(err error) bool {
	return errors.Is(err, jetstream.ErrKeyExists)
}

// Entry is one stored run record with the run id from its KV key. It is used by
// the issuer-capability watcher, which has no run id in hand.
type Entry struct {
	Run    string
	Record Record
}

// List reads every run record in the bucket. A malformed record is skipped and
// counted on agentruntime.app.refusals{app="unknown", typ="run",
// reason="record_undecodable"} instead of failing the whole scan; index entries
// are skipped. A bucket read failure is still returned so the caller retries.
func (s *Store) List(ctx context.Context) ([]Entry, error) {
	keys, err := s.kv.Keys(ctx)
	if errors.Is(err, jetstream.ErrNoKeysFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("runrecord: list runs: %w", err)
	}
	out := make([]Entry, 0, len(keys))
	for _, key := range keys {
		if strings.HasPrefix(key, mjtiPrefix) {
			continue
		}
		entry, err := s.kv.Get(ctx, key)
		if errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("runrecord: read run: %w", err)
		}
		rec, err := decodeRecord(entry.Value())
		if err == nil {
			if verr := validateRecord(rec); verr != nil {
				err = fmt.Errorf("%w: %w", ErrInvalidRecord, verr)
			}
		}
		run := ""
		if cut := strings.LastIndexByte(key, '.'); cut > 0 {
			run = key[cut+1:]
		}
		if err != nil || !natsx.ValidID(run) {
			telemetry.Metrics().AppRefusals.Add(ctx, telemetry.UnknownAppName(), telemetry.AppTyp("run"), telemetry.RefusalRecordUndecodable)
			continue
		}
		out = append(out, Entry{Run: run, Record: rec})
	}
	return out, nil
}

// FindRun reads a run's record from its run id alone, whatever tenant key it
// is stored under, for a caller keyed by the run id only (Run/Cancel, once the
// run's workflow state may be gone). It lists the keys "<tenant key>.<run>"
// with a server-side filter, never the whole bucket; the mjti index has more
// tokens and never matches. A missing run is ErrNotFound. Run ids are unique,
// so a run id under two tenant keys, or a record whose tenant key differs from
// its key, is ErrInvalidRecord rather than a guess.
func (s *Store) FindRun(ctx context.Context, run string) (Entry, error) {
	if !natsx.ValidID(run) {
		return Entry{}, fmt.Errorf("runrecord: run: %w", natsx.ErrInvalidID)
	}
	lister, err := s.kv.ListKeysFiltered(ctx, "*."+run)
	if errors.Is(err, jetstream.ErrNoKeysFound) {
		return Entry{}, ErrNotFound
	}
	if err != nil {
		return Entry{}, fmt.Errorf("runrecord: find run: %w", err)
	}
	var keys []string
	for key := range lister.Keys() {
		keys = append(keys, key)
	}
	if err := ctx.Err(); err != nil {
		// The lister closes its channel on a cancelled context too: an
		// unfinished listing is not "no such run".
		return Entry{}, fmt.Errorf("runrecord: find run: %w", err)
	}
	// A listing may report a key twice under concurrent writes.
	keys = slices.Compact(slices.Sorted(slices.Values(keys)))
	switch len(keys) {
	case 0:
		return Entry{}, ErrNotFound
	case 1:
	default:
		return Entry{}, fmt.Errorf("%w: run id under more than one tenant key", ErrInvalidRecord)
	}
	tk, err := tenancy.ParseKey(strings.TrimSuffix(keys[0], "."+run))
	if err != nil {
		return Entry{}, fmt.Errorf("%w: run key: %w", ErrInvalidRecord, err)
	}
	rec, err := s.Get(ctx, tk, run)
	if err != nil {
		return Entry{}, err
	}
	if err := validateRecord(rec); err != nil {
		return Entry{}, fmt.Errorf("%w: %w", ErrInvalidRecord, err)
	}
	if rec.TenantKey != tk {
		return Entry{}, fmt.Errorf("%w: tenant key differs from its run key", ErrInvalidRecord)
	}
	return Entry{Run: run, Record: rec}, nil
}

// PutMJTIIndex writes the index entry an early cancel uses to find the run for
// (tenant key, thread, mjti). It is written before the run starts (R2-2).
func (s *Store) PutMJTIIndex(ctx context.Context, tk tenancy.Key, at, mjti, run string) error {
	key, err := MJTIKey(tk, at, mjti)
	if err != nil {
		return err
	}
	if !natsx.ValidID(run) {
		return fmt.Errorf("runrecord: run: %w", natsx.ErrInvalidID)
	}
	if _, err := s.kv.Put(ctx, key, []byte(run)); err != nil {
		return fmt.Errorf("runrecord: put mjti index: %w", err)
	}
	return nil
}

// RunForMJTI resolves the run started for (tenant key, thread, mjti). A
// missing entry is ErrNotFound.
func (s *Store) RunForMJTI(ctx context.Context, tk tenancy.Key, at, mjti string) (string, error) {
	key, err := MJTIKey(tk, at, mjti)
	if err != nil {
		return "", err
	}
	entry, err := s.kv.Get(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("runrecord: get mjti index: %w", err)
	}
	run := string(entry.Value())
	if !natsx.ValidID(run) {
		return "", fmt.Errorf("runrecord: mjti index run: %w", natsx.ErrInvalidID)
	}
	return run, nil
}

// Abandoned reports whether the run's record carries the abandoned mark. A
// missing record is not abandoned. It is the sandbox session's fence.
func (s *Store) Abandoned(ctx context.Context, tk tenancy.Key, run string) (bool, error) {
	rec, err := s.Get(ctx, tk, run)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return rec.Abandoned, nil
}
