// Package memstore is the cgo-free in-memory reference store.Store. The
// storetest suite is the authoritative definition of its behavior.
package memstore

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/store"
)

var errValidation = errors.New("apphost/store: validation failed")

type versionKey struct {
	issuer domain.Issuer
	tenant domain.Tenant
	name   domain.QualifiedName
	hash   domain.SkillHash
}

type stopKey struct {
	issuer domain.Issuer
	tenant domain.Tenant
	target domain.StopTarget
}

type publisherKey struct {
	issuer domain.Issuer
	id     domain.PublisherKeyID
}

type publisherRecord struct {
	key    ed25519.PublicKey
	active bool
}

// Store is a fresh isolated in-memory store.
type Store struct {
	mu             sync.RWMutex
	versions       map[versionKey]domain.Version
	stops          map[stopKey]domain.Stop
	keys           map[publisherKey]publisherRecord
	adminAudits    map[domain.Issuer][]store.AdminAuditEntry
	deliveryAudits map[domain.Issuer][]store.DeliveryAudit
	nextAdminAudit int64
}

// New returns an empty store.
func New() *Store {
	return &Store{
		versions:       map[versionKey]domain.Version{},
		stops:          map[stopKey]domain.Stop{},
		keys:           map[publisherKey]publisherRecord{},
		adminAudits:    map[domain.Issuer][]store.AdminAuditEntry{},
		deliveryAudits: map[domain.Issuer][]store.DeliveryAudit{},
	}
}

// CreateVersion inserts a pending version, or returns the unchanged existing
// triple without an audit row.
func (s *Store) CreateVersion(_ context.Context, input store.NewVersion) (domain.Version, bool, error) {
	if err := domain.ValidateTenantFor(input.Name, input.Tenant); err != nil {
		return domain.Version{}, false, errValidation
	}
	key := versionKeyFrom(input.Issuer, input.Tenant, input.Name, input.Hash)
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.versions[key]; ok {
		return cloneVersion(existing), false, nil
	}
	version := domain.Version{
		Issuer: input.Issuer, Tenant: input.Tenant, Name: input.Name, Hash: input.Hash, State: domain.VersionPending,
		Description: input.Description, Tags: append([]string(nil), input.Tags...), SkillMD: input.SkillMD,
		BlobKey: input.BlobKey, SizeBytes: input.SizeBytes, PublishedBy: input.PublishedBy,
		PublisherKeyID: input.PublisherKeyID, Signature: append([]byte(nil), input.Signature...),
		PublishedAt: domain.CanonicalTime(input.PublishedAt),
	}
	s.versions[key] = version
	s.appendAdminAudit(key.issuer, key.tenant, input.PublishedAt, input.PublishedBy, "publish", key.name, key.hash, "", 0)
	return cloneVersion(version), true, nil
}

// GetVersion addresses exactly one issuer, tenant, name and hash.
func (s *Store) GetVersion(_ context.Context, iss domain.Issuer, ten domain.Tenant, name domain.QualifiedName, hash domain.SkillHash) (domain.Version, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	version, ok := s.versions[versionKeyFrom(iss, ten, name, hash)]
	if !ok {
		return domain.Version{}, store.ErrNotFound
	}
	return cloneVersion(version), nil
}

// ListVersions returns one tenant's versions, or all its names for an empty name.
func (s *Store) ListVersions(_ context.Context, iss domain.Issuer, ten domain.Tenant, name domain.QualifiedName) ([]domain.Version, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	versions := make([]domain.Version, 0)
	for _, version := range s.versions {
		if version.Issuer == iss && version.Tenant == ten && (name == "" || version.Name == name) {
			versions = append(versions, cloneVersion(version))
		}
	}
	sort.Slice(versions, func(i, j int) bool {
		if versions[i].Name != versions[j].Name {
			return versions[i].Name < versions[j].Name
		}
		return versions[i].Hash < versions[j].Hash
	})
	return versions, nil
}

// Approve applies an immutable policy to a pending version.
func (s *Store) Approve(_ context.Context, iss domain.Issuer, ten domain.Tenant, name domain.QualifiedName, hash domain.SkillHash, policy domain.Policy, by string, at time.Time, selfApprove bool) (domain.Version, error) {
	if err := domain.ValidateTenantFor(name, ten); err != nil {
		return domain.Version{}, errValidation
	}
	key := versionKeyFrom(iss, ten, name, hash)
	s.mu.Lock()
	defer s.mu.Unlock()
	version, ok := s.versions[key]
	if !ok {
		return domain.Version{}, store.ErrNotFound
	}
	if version.State != domain.VersionPending {
		return domain.Version{}, store.ErrConflict
	}
	version.State = domain.VersionApproved
	policyCopy := clonePolicy(policy)
	version.Policy = &policyCopy
	version.ApprovedBy, version.ApprovedAt = by, domain.CanonicalTime(at)
	version.DecidedBy, version.DecidedAt = by, domain.CanonicalTime(at)
	s.versions[key] = version
	s.appendAdminAudit(iss, ten, at, by, "approve", name, hash, "", 0)
	if selfApprove {
		entries := s.adminAudits[iss]
		entries[len(entries)-1].SelfApprove = true
		s.adminAudits[iss] = entries
	}
	return cloneVersion(version), nil
}

// Reject moves only a pending version to rejected, with no policy.
func (s *Store) Reject(_ context.Context, iss domain.Issuer, ten domain.Tenant, name domain.QualifiedName, hash domain.SkillHash, by string, at time.Time) (domain.Version, error) {
	if err := domain.ValidateTenantFor(name, ten); err != nil {
		return domain.Version{}, errValidation
	}
	key := versionKeyFrom(iss, ten, name, hash)
	s.mu.Lock()
	defer s.mu.Unlock()
	version, ok := s.versions[key]
	if !ok {
		return domain.Version{}, store.ErrNotFound
	}
	if version.State != domain.VersionPending {
		return domain.Version{}, store.ErrConflict
	}
	version.State = domain.VersionRejected
	version.DecidedBy, version.DecidedAt = by, domain.CanonicalTime(at)
	s.versions[key] = version
	s.appendAdminAudit(iss, ten, at, by, "reject", name, hash, "", 0)
	return cloneVersion(version), nil
}

// Retire moves only an approved version to retired and retains its policy.
func (s *Store) Retire(_ context.Context, iss domain.Issuer, ten domain.Tenant, name domain.QualifiedName, hash domain.SkillHash, by string, at time.Time) (domain.Version, error) {
	if err := domain.ValidateTenantFor(name, ten); err != nil {
		return domain.Version{}, errValidation
	}
	key := versionKeyFrom(iss, ten, name, hash)
	s.mu.Lock()
	defer s.mu.Unlock()
	version, ok := s.versions[key]
	if !ok {
		return domain.Version{}, store.ErrNotFound
	}
	if version.State != domain.VersionApproved {
		return domain.Version{}, store.ErrConflict
	}
	version.State = domain.VersionRetired
	version.DecidedBy, version.DecidedAt = by, domain.CanonicalTime(at)
	s.versions[key] = version
	s.appendAdminAudit(iss, ten, at, by, "retire", name, hash, "", 0)
	return cloneVersion(version), nil
}

// ApplyStop increments the sequence for one full target and writes its audit
// row under the same lock as the decision.
func (s *Store) ApplyStop(_ context.Context, iss domain.Issuer, ten domain.Tenant, request store.StopRequest) (domain.Stop, error) {
	if err := domain.ValidateTenantFor(request.Target.Name, ten); err != nil {
		return domain.Stop{}, errValidation
	}
	if request.Action != domain.ActionStop && request.Action != domain.ActionResume {
		return domain.Stop{}, errValidation
	}
	if request.Duration < 0 || request.Duration > domain.MaxStopDuration {
		return domain.Stop{}, errValidation
	}
	if request.Action == domain.ActionStop {
		reason := []rune(request.Reason)
		if len(reason) == 0 || len(reason) > domain.MaxReasonChars {
			return domain.Stop{}, errValidation
		}
	}
	key := stopKey{issuer: iss, tenant: ten, target: request.Target}
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.stops[key]
	decision := domain.Stop{
		Issuer: iss, Tenant: ten, Target: request.Target, Action: request.Action,
		Seq: previous.Seq + 1, Reason: request.Reason, Decided: domain.CanonicalTime(request.Decided),
		Duration: request.Duration, DecidedBy: request.By,
	}
	s.stops[key] = decision
	action := "stop"
	if request.Action == domain.ActionResume {
		action = "resume"
	}
	s.appendAdminAudit(iss, ten, request.Decided, request.By, action, request.Target.Name, request.Target.Hash, "", decision.Seq)
	return cloneStop(decision), nil
}

// StopsFor returns the latest decisions for the exact issuer, tenant and name.
func (s *Store) StopsFor(_ context.Context, iss domain.Issuer, ten domain.Tenant, name domain.QualifiedName) ([]domain.Stop, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	stops := make([]domain.Stop, 0)
	for key, decision := range s.stops {
		if key.issuer == iss && key.tenant == ten && key.target.Name == name {
			stops = append(stops, cloneStop(decision))
		}
	}
	sort.Slice(stops, func(i, j int) bool {
		if stops[i].Target.Hash != stops[j].Target.Hash {
			return stops[i].Target.Hash < stops[j].Target.Hash
		}
		return stops[i].Target.Space < stops[j].Target.Space
	})
	return stops, nil
}

// EnrollPublisherKey enrolls one key for exactly one issuer.
func (s *Store) EnrollPublisherKey(_ context.Context, iss domain.Issuer, pub ed25519.PublicKey, by string, at time.Time) (domain.PublisherKeyID, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", errValidation
	}
	id := domain.PublisherKeyIDOf(pub)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[publisherKey{issuer: iss, id: id}] = publisherRecord{key: append(ed25519.PublicKey(nil), pub...), active: true}
	s.appendAdminAudit(iss, "", at, by, "key_enroll", "", "", id, 0)
	return id, nil
}

// RevokePublisherKey makes a key unavailable to new signatures.
func (s *Store) RevokePublisherKey(_ context.Context, iss domain.Issuer, id domain.PublisherKeyID, by string, at time.Time) error {
	key := publisherKey{issuer: iss, id: id}
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.keys[key]
	if !ok || !record.active {
		return store.ErrNotFound
	}
	record.active = false
	s.keys[key] = record
	s.appendAdminAudit(iss, "", at, by, "key_revoke", "", "", id, 0)
	return nil
}

// PublisherKey returns an active key only from the matching issuer.
func (s *Store) PublisherKey(_ context.Context, iss domain.Issuer, id domain.PublisherKeyID) (ed25519.PublicKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	record, ok := s.keys[publisherKey{issuer: iss, id: id}]
	if !ok || !record.active {
		return nil, store.ErrNotFound
	}
	return append(ed25519.PublicKey(nil), record.key...), nil
}

// Usable selects the latest approved version per name after visibility,
// full-target stop and run-policy filtering.
func (s *Store) Usable(_ context.Context, query store.UsableQuery) ([]domain.Version, int, error) {
	if query.Caller.Tenant == "" {
		return nil, 0, errValidation
	}
	s.mu.RLock()
	versions := s.usableLocked(query.Issuer, query.Caller, query.RunState, query.Now)
	s.mu.RUnlock()
	sort.Slice(versions, func(i, j int) bool { return versions[i].Name < versions[j].Name })
	total := len(versions)
	if query.Limit > 0 && len(versions) > query.Limit {
		versions = versions[:query.Limit]
	}
	return cloneVersions(versions), total, nil
}

// Search applies the Usable filter, then case-folded OR token matching and
// score/name ordering. Query text is never retained or included in errors.
func (s *Store) Search(_ context.Context, query store.SearchQuery) ([]store.ScoredVersion, error) {
	if query.Caller.Tenant == "" {
		return nil, errValidation
	}
	s.mu.RLock()
	versions := s.usableLocked(query.Issuer, query.Caller, query.RunState, query.Now)
	s.mu.RUnlock()
	queryWords := words(query.Query)
	if len(queryWords) == 0 {
		return []store.ScoredVersion{}, nil
	}
	scored := make([]store.ScoredVersion, 0)
	top := 0
	for _, version := range versions {
		indexed := words(string(version.Name) + " " + version.Description + " " + strings.Join(version.Tags, " ") + " " + version.SkillMD)
		matched := 0
		for word := range queryWords {
			if _, ok := indexed[word]; ok {
				matched++
			}
		}
		if matched == 0 {
			continue
		}
		if matched > top {
			top = matched
		}
		scored = append(scored, store.ScoredVersion{Version: version, Score: float32(matched)})
	}
	for i := range scored {
		scored[i].Score /= float32(top)
	}
	sort.Slice(scored, func(i, j int) bool {
		if scored[i].Score != scored[j].Score {
			return scored[i].Score > scored[j].Score
		}
		return scored[i].Version.Name < scored[j].Version.Name
	})
	if query.Offset >= len(scored) {
		return []store.ScoredVersion{}, nil
	}
	if query.Offset > 0 {
		scored = scored[query.Offset:]
	}
	if query.Limit > 0 && len(scored) > query.Limit {
		scored = scored[:query.Limit]
	}
	for i := range scored {
		scored[i].Version = cloneVersion(scored[i].Version)
	}
	return scored, nil
}

// AppendDeliveryAudit retains one audit row without query content.
func (s *Store) AppendDeliveryAudit(_ context.Context, entry store.DeliveryAudit) error {
	if !slices.Contains(store.DeliveryOutcomes, entry.Outcome) {
		return errValidation
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry.At = domain.CanonicalTime(entry.At)
	s.deliveryAudits[entry.Issuer] = append(s.deliveryAudits[entry.Issuer], entry)
	return nil
}

// AdminAudit returns one issuer's chronological admin mutations.
func (s *Store) AdminAudit(_ context.Context, iss domain.Issuer) ([]store.AdminAuditEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]store.AdminAuditEntry(nil), s.adminAudits[iss]...), nil
}

// DeliveryAudits returns one issuer's chronological delivery decisions.
func (s *Store) DeliveryAudits(_ context.Context, iss domain.Issuer) ([]store.DeliveryAudit, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]store.DeliveryAudit(nil), s.deliveryAudits[iss]...), nil
}

// Ping reports that the in-memory store is available.
func (s *Store) Ping(context.Context) error { return nil }

func (s *Store) usableLocked(iss domain.Issuer, caller domain.Caller, state domain.RunState, now time.Time) []domain.Version {
	latest := map[domain.QualifiedName]domain.Version{}
	for _, version := range s.versions {
		if version.Issuer != iss || version.State != domain.VersionApproved {
			continue
		}
		if version.Tenant != "" && version.Tenant != caller.Tenant {
			continue
		}
		if current, ok := latest[version.Name]; !ok || version.ApprovedAt.After(current.ApprovedAt) ||
			(version.ApprovedAt.Equal(current.ApprovedAt) && version.Hash > current.Hash) {
			latest[version.Name] = version
		}
	}
	versions := make([]domain.Version, 0, len(latest))
	for _, version := range latest {
		if version.Tenant != "" && version.Tenant != caller.Tenant {
			continue
		}
		if !domain.Visible(version.Name, caller) {
			continue
		}
		stopped := false
		for _, decision := range s.stops {
			if decision.Issuer == version.Issuer && decision.Tenant == version.Tenant && decision.Target.Name == version.Name &&
				decision.InEffect(now) && decision.Covers(version.Name, version.Hash, caller.Space) {
				stopped = true
				break
			}
		}
		if stopped || version.Policy == nil || !version.Policy.Admits(state) {
			continue
		}
		versions = append(versions, version)
	}
	return versions
}

func (s *Store) appendAdminAudit(iss domain.Issuer, ten domain.Tenant, at time.Time, admin, action string, name domain.QualifiedName, hash domain.SkillHash, keyID domain.PublisherKeyID, seq int64) {
	s.nextAdminAudit++
	s.adminAudits[iss] = append(s.adminAudits[iss], store.AdminAuditEntry{
		ID: s.nextAdminAudit, Issuer: iss, Tenant: ten, At: domain.CanonicalTime(at), Admin: admin, Action: action,
		SkillName: name, SkillHash: hash, KeyID: keyID, Seq: seq,
	})
}

func versionKeyFrom(iss domain.Issuer, ten domain.Tenant, name domain.QualifiedName, hash domain.SkillHash) versionKey {
	return versionKey{issuer: iss, tenant: ten, name: name, hash: hash}
}

func clonePolicy(policy domain.Policy) domain.Policy {
	policy.MaxClassification.Compartments = append([]string(nil), policy.MaxClassification.Compartments...)
	policy.Tools = append([]string(nil), policy.Tools...)
	return policy
}

func cloneVersion(version domain.Version) domain.Version {
	version.Tags = append([]string(nil), version.Tags...)
	version.Signature = append([]byte(nil), version.Signature...)
	if version.Policy != nil {
		policy := clonePolicy(*version.Policy)
		version.Policy = &policy
	}
	return version
}

func cloneVersions(versions []domain.Version) []domain.Version {
	cloned := make([]domain.Version, len(versions))
	for i, version := range versions {
		cloned[i] = cloneVersion(version)
	}
	return cloned
}

func cloneStop(stop domain.Stop) domain.Stop { return stop }

func words(text string) map[string]struct{} {
	result := map[string]struct{}{}
	for _, word := range strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		result[strings.ToLower(word)] = struct{}{}
	}
	return result
}

var _ store.Store = (*Store)(nil)
