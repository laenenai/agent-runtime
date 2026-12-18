package appcontrols

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// SkillRef is one skill (and its pinned version hash) a run uses.
type SkillRef struct {
	Name string `json:"name"`
	Hash string `json:"hash,omitempty"`
}

// RunScope is the set of targets a run is currently subject to. Space is the
// thread's CURRENT space from its thread settings; SpaceKnown false means the
// space could not be determined and the check fails closed.
type RunScope struct {
	TK         tenancy.Key `json:"tk"`
	AT         string      `json:"at"`
	Run        string      `json:"run"`
	MJTI       string      `json:"mjti,omitempty"`
	Space      string      `json:"space,omitempty"`
	SpaceKnown bool        `json:"space_known"`
	Skills     []SkillRef  `json:"skills,omitempty"`
	Tools      []string    `json:"tools,omitempty"`
	// App is the run's issuer registry name, the app label on the refusal
	// metric. A plain string because RunScope is journaled.
	App string `json:"app,omitempty"`
}

// Stop describes the app control stop that applies to a run, if any.
type Stop struct {
	Kind            string `json:"kind,omitempty"`
	Name            string `json:"name,omitempty"`
	Hash            string `json:"hash,omitempty"`
	Space           string `json:"space,omitempty"`
	Reason          string `json:"reason,omitempty"`
	Decided         int64  `json:"decided,omitempty"`
	DurationSeconds int64  `json:"duration_seconds,omitempty"`
}

type candidate struct {
	key   string
	kind  string
	name  string
	hash  string
	space string
}

// CheckRun reads the authoritative app-control records for a run's tenant and
// reports whether any active stop covers it. SpaceKnown false fails closed. An
// undecodable app or appcancel record fails closed for the whole tenant key and
// is counted on agentruntime.app.refusals{reason="record_undecodable"}.
func (s *Store) CheckRun(ctx context.Context, sc RunScope, now time.Time) (Stop, bool, error) {
	if err := checkTenantKey(sc.TK); err != nil {
		return Stop{}, false, err
	}
	if !sc.SpaceKnown {
		return Stop{Kind: "space"}, true, nil
	}

	records, failClosed, err := s.loadRecords(ctx, sc)
	if err != nil {
		return Stop{}, false, err
	}
	if failClosed {
		return Stop{Kind: "tenant"}, true, nil
	}

	for _, c := range sc.candidates() {
		rec, ok := records[c.key]
		if !ok || !rec.active(now) {
			continue
		}
		return Stop{
			Kind:            c.kind,
			Name:            c.name,
			Hash:            c.hash,
			Space:           c.space,
			Reason:          rec.Reason,
			Decided:         rec.Decided,
			DurationSeconds: rec.DurationSeconds,
		}, true, nil
	}
	return Stop{}, false, nil
}

// loadRecords reads and validates every app/appcancel record of tk once. A
// malformed record returns failClosed true after counting the refusal.
func (s *Store) loadRecords(ctx context.Context, sc RunScope) (map[string]Record, bool, error) {
	keys, err := s.tenantRecordKeys(ctx, sc.TK)
	if err != nil {
		return nil, false, err
	}
	records := make(map[string]Record, len(keys))
	for _, key := range keys {
		entry, getErr := s.kv.Get(ctx, key)
		if errors.Is(getErr, jetstream.ErrKeyNotFound) || errors.Is(getErr, jetstream.ErrKeyDeleted) {
			continue
		}
		if getErr != nil {
			return nil, false, fmt.Errorf("appcontrols: read record: %w", getErr)
		}
		if strings.HasPrefix(key, appCancelPrefix) {
			if !ValidStoredRecord(key, entry.Value()) {
				recordUndecodable(ctx, sc.App)
				return nil, true, nil
			}
			continue
		}
		if !ValidStoredRecord(key, entry.Value()) {
			recordUndecodable(ctx, sc.App)
			return nil, true, nil
		}
		rec, decErr := DecodeRecord(entry.Value())
		if decErr != nil {
			recordUndecodable(ctx, sc.App)
			return nil, true, nil
		}
		records[key] = rec
	}
	return records, false, nil
}

// StoppedTools loads the tenant's records once and reports which of tools have
// an active tool stop covering sc. A stop of another kind that covers the run
// (tenant, space, thread, run or skill) is returned as stopped with its Stop.
func (s *Store) StoppedTools(ctx context.Context, sc RunScope, tools []string, now time.Time) (hidden []string, stop Stop, stopped bool, err error) {
	if err := checkTenantKey(sc.TK); err != nil {
		return nil, Stop{}, false, err
	}
	if !sc.SpaceKnown {
		return nil, Stop{Kind: "space"}, true, nil
	}
	records, failClosed, err := s.loadRecords(ctx, sc)
	if err != nil {
		return nil, Stop{}, false, err
	}
	if failClosed {
		return nil, Stop{Kind: "tenant"}, true, nil
	}
	base := sc
	base.Tools = nil
	for _, c := range base.candidates() {
		rec, ok := records[c.key]
		if !ok || !rec.active(now) {
			continue
		}
		return nil, Stop{
			Kind:            c.kind,
			Name:            c.name,
			Hash:            c.hash,
			Space:           c.space,
			Reason:          rec.Reason,
			Decided:         rec.Decided,
			DurationSeconds: rec.DurationSeconds,
		}, true, nil
	}
	hiddenSet := make(map[string]bool)
	names := append([]string(nil), tools...)
	sort.Strings(names)
	for _, tool := range names {
		if tool == "" {
			continue
		}
		checks := []candidate{{key: StopKey(sc.TK, "tool", tool, "", "")}}
		if sc.Space != "" {
			checks = append(checks, candidate{key: StopKey(sc.TK, "tool", tool, "", sc.Space)})
		}
		for _, c := range checks {
			if rec, ok := records[c.key]; ok && rec.active(now) {
				hiddenSet[tool] = true
				break
			}
		}
	}
	hidden = make([]string, 0, len(hiddenSet))
	for name := range hiddenSet {
		hidden = append(hidden, name)
	}
	sort.Strings(hidden)
	return hidden, Stop{}, false, nil
}

// recordUndecodable counts an undecodable record under the run's app label.
// A run without a registry name records nothing here: no metric carries an
// empty app, and the controls watcher counts the same record under the
// reserved label unknown.
func recordUndecodable(ctx context.Context, app string) {
	telemetry.Metrics().AppRefusals.Add(ctx, telemetry.AppNameFromRegistry(app), telemetry.AppTyp("control"), telemetry.RefusalRecordUndecodable)
}

// ValidStoredRecord reports whether key names an app or appcancel record with a
// valid shape and decodable value. A false result is treated as a fail-closed
// stop of the tenant by CheckRun and the controls watcher.
func ValidStoredRecord(key string, raw []byte) bool {
	switch {
	case strings.HasPrefix(key, appCancelPrefix):
		return ValidateCancelKeyShape(key) && validCancelRecord(raw)
	case strings.HasPrefix(key, appPrefix):
		_, err := DecodeRecord(raw)
		return ValidateStopKeyShape(key) && err == nil
	default:
		return false
	}
}

// ValidateCancelKeyShape reports whether key is appcancel.<tk>.<at>.<mjti>.
func ValidateCancelKeyShape(key string) bool {
	parts := strings.Split(key, ".")
	if len(parts) != 4 || parts[0] != "appcancel" {
		return false
	}
	if _, err := tenancy.ParseKey(parts[1]); err != nil {
		return false
	}
	return parts[2] != "" && parts[3] != "" && natsx.ValidID(parts[2]) && natsx.ValidID(parts[3])
}

func validCancelRecord(raw []byte) bool {
	var rec struct {
		Seq     uint64 `json:"seq"`
		State   string `json:"state"`
		Decided int64  `json:"decided"`
		Until   int64  `json:"until"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		return false
	}
	return rec.Seq > 0 && rec.State != "" && rec.Decided > 0
}

// Active reports whether the record is a stop in force at now.
func (r Record) Active(now time.Time) bool {
	if r.State != StateStopped {
		return false
	}
	if r.DurationSeconds == 0 {
		return true
	}
	end := time.Unix(r.Decided, 0).Add(time.Duration(r.DurationSeconds) * time.Second)
	return now.Before(end)
}

func (r Record) active(now time.Time) bool { return r.Active(now) }

// tenantRecordKeys lists every app/appcancel key belonging to tk. Missing keys
// are not an error. The listing is filtered by the tenant key prefix, so a
// growing bucket of other tenants' records is never scanned on every check.
func (s *Store) tenantRecordKeys(ctx context.Context, tk tenancy.Key) ([]string, error) {
	filters := []string{
		appPrefix + tk.String() + ".>",
		appCancelPrefix + tk.String() + ".>",
	}
	lister, err := s.kv.ListKeysFiltered(ctx, filters...)
	if errors.Is(err, jetstream.ErrNoKeysFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("appcontrols: list records: %w", err)
	}
	seen := make(map[string]bool)
	out := make([]string, 0)
	for key := range lister.Keys() {
		if keyTenant, ok := TenantKeyOfKey(key); !ok || keyTenant != tk {
			continue
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("appcontrols: list records: %w", err)
	}
	sort.Strings(out)
	return out, nil
}

// candidates lists the exact keys that can stop sc, in precedence order. A
// space-scoped stop is a distinct target and only matches a non-empty current
// space; tenant-wide, thread and run stops still apply to a run with no space.
func (sc RunScope) candidates() []candidate {
	tk := sc.TK
	var out []candidate
	add := func(kind, name, hash, space string) {
		out = append(out, candidate{
			key:   StopKey(tk, kind, name, hash, space),
			kind:  kind,
			name:  name,
			hash:  hash,
			space: space,
		})
	}

	add("tenant", "", "", "")
	if sc.Space != "" {
		add("space", sc.Space, "", "")
	}
	if sc.AT != "" {
		add("thread", sc.AT, "", "")
	}
	if sc.Run != "" {
		add("run", sc.Run, "", "")
	}
	tools := append([]string(nil), sc.Tools...)
	sort.Strings(tools)
	for _, tool := range tools {
		if tool == "" {
			continue
		}
		add("tool", tool, "", "")
		if sc.Space != "" {
			add("tool", tool, "", sc.Space)
		}
	}
	skills := append([]SkillRef(nil), sc.Skills...)
	sort.Slice(skills, func(i, j int) bool {
		if skills[i].Name != skills[j].Name {
			return skills[i].Name < skills[j].Name
		}
		return skills[i].Hash < skills[j].Hash
	})
	for _, skill := range skills {
		if skill.Name == "" {
			continue
		}
		add("skill", skill.Name, "", "")
		if sc.Space != "" {
			add("skill", skill.Name, "", sc.Space)
		}
		if skill.Hash != "" {
			add("skill", skill.Name, skill.Hash, "")
			if sc.Space != "" {
				add("skill", skill.Name, skill.Hash, sc.Space)
			}
		}
	}
	return out
}
