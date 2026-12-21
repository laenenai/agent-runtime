package appauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
)

// Change is one difference between the current issuers bucket and the file an
// operator is applying. Action is "add", "remove" or "update". Field names the
// member that changed: "entry", a capability, "endpoint" or "audience".
type Change struct {
	Action          string
	Issuer          string
	Capability      Capability
	Field           string
	Old, New        string
	RequiresConfirm bool
}

// String renders one diff line. It carries issuer ids, capability names,
// endpoints and audiences, never a JWKS URL's query or userinfo.
func (c Change) String() string {
	switch c.Action {
	case "add":
		if c.Field == "entry" {
			return "+ entry " + c.Issuer
		}
		return fmt.Sprintf("+ capability %s/%s endpoint=%s audience=%s", c.Issuer, c.Capability, c.Old, c.New)
	case "remove":
		if c.Field == "entry" {
			return "- entry " + c.Issuer
		}
		return fmt.Sprintf("- capability %s/%s endpoint=%s audience=%s", c.Issuer, c.Capability, c.Old, c.New)
	default:
		if c.Capability == "" {
			return fmt.Sprintf("~ %s %s %s -> %s", c.Field, c.Issuer, c.Old, c.New)
		}
		return fmt.Sprintf("~ %s %s/%s %s -> %s", c.Field, c.Issuer, c.Capability, c.Old, c.New)
	}
}

// Diff is the ordered list of changes between two registries.
type Diff []Change

// NeedsConfirm reports whether applying the diff removes an entry or a capability.
// An endpoint or audience change suspends the capability and needs no confirmation.
func (d Diff) NeedsConfirm() bool {
	for _, c := range d {
		if c.RequiresConfirm {
			return true
		}
	}
	return false
}

// String renders every change one per line, in deterministic order.
func (d Diff) String() string {
	var b strings.Builder
	for _, c := range d {
		b.WriteString(c.String())
		b.WriteByte('\n')
	}
	return b.String()
}

// DiffRegistries compares the current issuer entries with desired. Generation
// changes alone are not a difference: artctl increments the generation when it
// writes a changed entry.
func DiffRegistries(current, desired map[string]Issuer) Diff {
	issuers := make([]string, 0, len(current)+len(desired))
	seen := make(map[string]bool)
	for iss := range current {
		if !seen[iss] {
			seen[iss] = true
			issuers = append(issuers, iss)
		}
	}
	for iss := range desired {
		if !seen[iss] {
			seen[iss] = true
			issuers = append(issuers, iss)
		}
	}
	sort.Strings(issuers)

	var diff Diff
	for _, iss := range issuers {
		oldIss, hadOld := current[iss]
		newIss, hasNew := desired[iss]
		switch {
		case !hadOld && hasNew:
			diff = append(diff, Change{Action: "add", Issuer: iss, Field: "entry"})
			diff = append(diff, capabilityAdds(iss, newIss)...)
		case hadOld && !hasNew:
			diff = append(diff, Change{Action: "remove", Issuer: iss, Field: "entry", RequiresConfirm: true})
			diff = append(diff, capabilityRemoves(iss, oldIss)...)
		case hadOld && hasNew:
			diff = append(diff, entryDiff(iss, oldIss, newIss)...)
			diff = append(diff, capabilityDiff(iss, oldIss, newIss)...)
		}
	}
	return diff
}

// capabilityAdds lists every capability a new entry brings.
func capabilityAdds(iss string, cfg Issuer) []Change {
	caps := sortedCapabilities(cfg.Capabilities)
	out := make([]Change, 0, len(caps))
	for _, cap := range caps {
		ep := cfg.Capabilities[cap]
		out = append(out, Change{
			Action:     "add",
			Issuer:     iss,
			Capability: cap,
			Field:      "capability",
			Old:        ep.URL,
			New:        ep.Audience,
		})
	}
	return out
}

// capabilityRemoves lists every capability a removed entry removes.
func capabilityRemoves(iss string, cfg Issuer) []Change {
	caps := sortedCapabilities(cfg.Capabilities)
	out := make([]Change, 0, len(caps))
	for _, cap := range caps {
		ep := cfg.Capabilities[cap]
		out = append(out, Change{
			Action:          "remove",
			Issuer:          iss,
			Capability:      cap,
			Field:           "capability",
			Old:             ep.URL,
			New:             ep.Audience,
			RequiresConfirm: true,
		})
	}
	return out
}

// entryDiff compares the non-capability members of one issuer entry.
func entryDiff(iss string, oldIss, newIss Issuer) []Change {
	var out []Change
	add := func(field, oldValue, newValue string) {
		if oldValue != newValue {
			out = append(out, Change{Action: "update", Issuer: iss, Field: field, Old: oldValue, New: newValue})
		}
	}
	add("entry.deployment_id", oldIss.DeploymentID, newIss.DeploymentID)
	if oldIss.Name != newIss.Name {
		// A name change breaks the app label's continuity on dashboards.
		out = append(out, Change{Action: "update", Issuer: iss, Field: "entry.name", Old: oldIss.Name, New: newIss.Name, RequiresConfirm: true})
	}
	add("entry.litellm_key_ref", oldIss.LiteLLMKeyRef, newIss.LiteLLMKeyRef)
	add("entry.jwks_url", oldIss.JWKSURL, newIss.JWKSURL)
	add("entry.client_cert_sha256", oldIss.ClientCertSHA256, newIss.ClientCertSHA256)
	add("entry.dev", fmt.Sprint(oldIss.Dev), fmt.Sprint(newIss.Dev))
	add("entry.quotas", fmt.Sprintf("%+v", oldIss.Quotas), fmt.Sprintf("%+v", newIss.Quotas))
	add("entry.skills_dir", oldIss.SkillsDir, newIss.SkillsDir)
	add("entry.default_tools", strings.Join(oldIss.DefaultTools, ","), strings.Join(newIss.DefaultTools, ","))
	return out
}

// capabilityDiff compares the capabilities of one issuer entry.
func capabilityDiff(iss string, oldIss, newIss Issuer) []Change {
	capsSet := make(map[Capability]bool)
	for cap := range oldIss.Capabilities {
		capsSet[cap] = true
	}
	for cap := range newIss.Capabilities {
		capsSet[cap] = true
	}
	caps := sortedCapabilitiesFromSet(capsSet)
	var out []Change
	for _, cap := range caps {
		oldEP, hadOld := oldIss.Capabilities[cap]
		newEP, hasNew := newIss.Capabilities[cap]
		switch {
		case hadOld && !hasNew:
			out = append(out, Change{
				Action:          "remove",
				Issuer:          iss,
				Capability:      cap,
				Field:           "capability",
				Old:             oldEP.URL,
				New:             oldEP.Audience,
				RequiresConfirm: true,
			})
		case !hadOld && hasNew:
			out = append(out, Change{
				Action:     "add",
				Issuer:     iss,
				Capability: cap,
				Field:      "capability",
				Old:        newEP.URL,
				New:        newEP.Audience,
			})
		case hadOld && hasNew:
			if oldEP.URL != newEP.URL {
				out = append(out, Change{
					Action:     "update",
					Issuer:     iss,
					Capability: cap,
					Field:      "endpoint",
					Old:        oldEP.URL,
					New:        newEP.URL,
				})
			}
			if oldEP.Audience != newEP.Audience {
				out = append(out, Change{
					Action:     "update",
					Issuer:     iss,
					Capability: cap,
					Field:      "audience",
					Old:        oldEP.Audience,
					New:        newEP.Audience,
				})
			}
		}
	}
	return out
}

// sortedCapabilities returns cfg's capability names in order.
func sortedCapabilities(cfg map[Capability]Endpoint) []Capability {
	set := make(map[Capability]bool, len(cfg))
	for c := range cfg {
		set[c] = true
	}
	return sortedCapabilitiesFromSet(set)
}

// sortedCapabilitiesFromSet returns the capability names in order.
func sortedCapabilitiesFromSet(set map[Capability]bool) []Capability {
	out := make([]Capability, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// ApplyIssuers writes desired into the issuers bucket after printing the diff.
// It refuses any entry or capability removal unless confirm is true, and writes
// nothing when it refuses. Each changed entry's generation is incremented, so a
// stale node reading the KV sees the change before it next verifies anything.
func ApplyIssuers(ctx context.Context, js jetstream.JetStream, desired *Registry, confirm bool, out io.Writer) error {
	if js == nil || desired == nil {
		return fmt.Errorf("appauth: apply issuers: %w", ErrRefused)
	}
	// The registry may be applied before the runtime first starts, so the
	// bucket is created here when it is missing.
	if err := natsx.EnsureIssuersBucket(ctx, js, 1); err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	current, err := readKVEntries(ctx, js)
	if err != nil {
		return err
	}
	desiredMap := desired.entries()
	if err := validateDesiredEntries(desiredMap); err != nil {
		return err
	}
	if err := validateCertPins(desiredMap); err != nil {
		return err
	}
	diff := DiffRegistries(current, desiredMap)
	if out == nil {
		out = io.Discard
	}
	if _, err := io.WriteString(out, diff.String()); err != nil {
		return fmt.Errorf("appauth: write diff: %w", err)
	}
	if diff.NeedsConfirm() && !confirm {
		return errors.New("appauth: removing an entry or capability requires --confirm; nothing was written")
	}

	kv, err := js.KeyValue(ctx, natsx.KVIssuers)
	if err != nil {
		return fmt.Errorf("%w: open kv %s", ErrUnavailable, natsx.KVIssuers)
	}
	issuers := make([]string, 0, len(desiredMap))
	for iss := range desiredMap {
		issuers = append(issuers, iss)
	}
	sort.Strings(issuers)
	for _, iss := range issuers {
		cfg := desiredMap[iss]
		old, existed := current[iss]
		if existed && sameConfig(old, cfg) {
			continue
		}
		gen := uint64(1)
		if existed && old.Generation > 0 {
			gen = old.Generation + 1
		}
		data, err := marshalIssuerRecord(issuerRecordFromIssuer(cfg, gen))
		if err != nil {
			return err
		}
		if _, err := kv.Put(ctx, issuerKey(iss), data); err != nil {
			return fmt.Errorf("appauth: write issuer %s: %w", iss, err)
		}
	}
	for iss := range current {
		if _, ok := desiredMap[iss]; ok {
			continue
		}
		if err := kv.Delete(ctx, issuerKey(iss)); err != nil {
			return fmt.Errorf("appauth: remove issuer %s: %w", iss, err)
		}
	}
	return nil
}

// validateDesiredEntries re-checks the name and model-key confinement on the
// registry handed to ApplyIssuers, so a registry built without LoadIssuers
// cannot write an invalid entry into the KV bucket.
func validateDesiredEntries(entries map[string]Issuer) error {
	issuers := make([]string, 0, len(entries))
	for iss := range entries {
		issuers = append(issuers, iss)
	}
	sort.Strings(issuers)
	seenNames := make(map[string]string, len(entries))
	for i, iss := range issuers {
		cfg := entries[iss]
		ic := issuerConfig{Iss: cfg.Iss, Name: cfg.Name, LiteLLMKeyRef: cfg.LiteLLMKeyRef}
		if err := validateIssuerName(ic, i, seenNames); err != nil {
			return err
		}
		if err := validateLiteLLMKeyRef(ic, i); err != nil {
			return err
		}
	}
	return nil
}

// entries returns a copy of r's configured issuers.
func (r *Registry) entries() map[string]Issuer {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]Issuer, len(r.issuers))
	for iss, entry := range r.issuers {
		out[iss] = entry.Issuer
	}
	return out
}

// Issuers returns a copy of the registry's loaded issuer entries, sorted by Iss.
// A KV-backed registry keeps this view current with the bucket watcher, so a
// startup sweep can find issues that lost hold capabilities while the process
// was down.
func (r *Registry) Issuers() []Issuer {
	if r == nil {
		return nil
	}
	entries := r.entries()
	out := make([]Issuer, 0, len(entries))
	for _, iss := range entries {
		out = append(out, iss)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Iss < out[j].Iss })
	return out
}

// readKVRecords reads every current issuer record from the bucket.
func readKVRecords(ctx context.Context, js jetstream.JetStream) ([]issuerRecord, error) {
	opCtx, cancel := context.WithTimeout(ctx, kvOpTimeout)
	defer cancel()
	kv, err := js.KeyValue(opCtx, natsx.KVIssuers)
	if err != nil {
		return nil, fmt.Errorf("%w: open kv %s", ErrUnavailable, natsx.KVIssuers)
	}
	keys, err := kv.Keys(opCtx)
	if err != nil {
		if errors.Is(err, jetstream.ErrNoKeysFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: list kv %s", ErrUnavailable, natsx.KVIssuers)
	}
	records := make([]issuerRecord, 0, len(keys))
	for _, key := range keys {
		entry, err := kv.Get(opCtx, key)
		if err != nil {
			if errors.Is(err, jetstream.ErrKeyNotFound) {
				continue
			}
			return nil, fmt.Errorf("%w: read kv %s", ErrUnavailable, natsx.KVIssuers)
		}
		rec, err := decodeIssuerRecord(entry.Value())
		if err != nil {
			return nil, fmt.Errorf("appauth: decode issuer entry %s: %w", key, ErrRefused)
		}
		records = append(records, rec)
	}
	return records, nil
}

// readKVEntries reads every current issuer entry from the bucket as a map.
func readKVEntries(ctx context.Context, js jetstream.JetStream) (map[string]Issuer, error) {
	records, err := readKVRecords(ctx, js)
	if err != nil {
		return nil, err
	}
	out := make(map[string]Issuer, len(records))
	for _, rec := range records {
		out[rec.Iss] = issuerFromRecord(rec)
	}
	return out, nil
}

// marshalIssuerRecord encodes one entry for the KV bucket.
func marshalIssuerRecord(rec issuerRecord) ([]byte, error) {
	data, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("appauth: encode issuer %s: %w", rec.Iss, err)
	}
	return data, nil
}

// sameConfig reports whether two issuers are identical ignoring generation.
func sameConfig(a, b Issuer) bool {
	a.Generation = 0
	b.Generation = 0
	return reflect.DeepEqual(a, b)
}
