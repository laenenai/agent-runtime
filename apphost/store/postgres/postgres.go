// Package postgres implements apphost's store port with issuer- and
// tenant-keyed Postgres transactions. Driver errors are opaque so queries,
// content and DSNs never cross the storage boundary.
package postgres

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/store"
	"github.com/laenenai/agent-runtime/apphost/store/postgres/db"
)

var errValidation = errors.New("apphost/postgres: validation failed")

// Config configures a Postgres store and always renders with its DSN redacted.
type Config struct {
	DSN      config.DSN
	MaxConns int32
}

// String redacts Config because it transitively holds a DSN.
func (c Config) String() string { return "postgres.Config(redacted)" }

// Format redacts every fmt verb because Config holds a DSN.
func (c Config) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, c.String()) }

// MarshalJSON redacts Config rather than serialising its DSN.
func (c Config) MarshalJSON() ([]byte, error) { return json.Marshal(c.String()) }

// LogValue redacts Config in structured logs.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

// Store is an issuer- and tenant-isolated Postgres store.
type Store struct {
	pool    *pgxpool.Pool
	queries *db.Queries
}

// parsePoolConfig uses pgx's libpq-compatible environment fallback, including
// PGSSLROOTCERT, without exposing the DSN. MaxConns defaults to ten.
func parsePoolConfig(cfg Config) (*pgxpool.Config, error) {
	poolConfig, err := pgxpool.ParseConfig(cfg.DSN.Reveal())
	if err != nil {
		return nil, unavailable("parse configuration")
	}
	if cfg.MaxConns < 0 {
		return nil, errValidation
	}
	if cfg.MaxConns == 0 {
		cfg.MaxConns = 10
	}
	poolConfig.MaxConns = cfg.MaxConns
	return poolConfig, nil
}

// Open connects a pool and verifies it with Ping. MaxConns defaults to ten.
func Open(ctx context.Context, cfg Config) (*Store, error) {
	poolConfig, err := parsePoolConfig(cfg)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, unavailable("open pool")
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, unavailable("ping")
	}
	return &Store{pool: pool, queries: db.New(pool)}, nil
}

// Close releases all pool connections.
func (s *Store) Close() { s.pool.Close() }

// CreateVersion inserts one pending version and its audit row in one
// transaction. Existing records are returned unchanged without an audit row.
func (s *Store) CreateVersion(ctx context.Context, input store.NewVersion) (domain.Version, bool, error) {
	if err := domain.ValidateTenantFor(input.Name, input.Tenant); err != nil {
		return domain.Version{}, false, errValidation
	}
	var result domain.Version
	created := false
	publishedAt := domain.CanonicalTime(input.PublishedAt)
	level, levelID := input.Name.Level()
	err := s.withTx(ctx, "create version", func(ctx context.Context, q *db.Queries) error {
		if err := q.CreateSkill(ctx, db.CreateSkillParams{
			Issuer: string(input.Issuer), Tenant: string(input.Tenant), Name: string(input.Name),
			Level: string(level), LevelID: levelID, CreatedAt: timestamp(publishedAt),
		}); err != nil {
			return unavailable("create skill")
		}
		row, err := q.CreateVersion(ctx, db.CreateVersionParams{
			Issuer: string(input.Issuer), Tenant: string(input.Tenant), Name: string(input.Name), Hash: string(input.Hash),
			Description: input.Description, Tags: nonNilStrings(input.Tags), TagsText: strings.Join(input.Tags, " "),
			SkillMd: input.SkillMD, BlobKey: input.BlobKey, SizeBytes: input.SizeBytes,
			PublishedBy: input.PublishedBy, PublisherKeyID: string(input.PublisherKeyID),
			Signature: input.Signature, PublishedAt: timestamp(publishedAt),
		})
		if err == nil {
			created = true
			result = versionFromDB(row)
			return insertAdminAudit(ctx, q, input.Issuer, input.Tenant, publishedAt, input.PublishedBy, "publish", input.Name, input.Hash, "", nil, false)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return unavailable("create version")
		}
		row, err = q.GetVersion(ctx, versionParams(input.Issuer, input.Tenant, input.Name, input.Hash))
		if err != nil {
			return versionQueryError("read existing version", err)
		}
		result = versionFromDB(row)
		return nil
	})
	if err != nil {
		return domain.Version{}, false, err
	}
	return result, created, nil
}

// GetVersion returns exactly one issuer, tenant, name and hash.
func (s *Store) GetVersion(ctx context.Context, iss domain.Issuer, ten domain.Tenant, name domain.QualifiedName, hash domain.SkillHash) (domain.Version, error) {
	row, err := s.queries.GetVersion(ctx, versionParams(iss, ten, name, hash))
	if err != nil {
		return domain.Version{}, versionQueryError("get version", err)
	}
	return versionFromDB(row), nil
}

// ListVersions returns one tenant's versions ordered by name and hash.
func (s *Store) ListVersions(ctx context.Context, iss domain.Issuer, ten domain.Tenant, name domain.QualifiedName) ([]domain.Version, error) {
	rows, err := s.queries.ListVersions(ctx, db.ListVersionsParams{
		Issuer: string(iss), Tenant: string(ten), ListName: string(name),
	})
	if err != nil {
		return nil, unavailable("list versions")
	}
	return versionsFromDB(rows), nil
}

// Approve applies a policy to a pending version and writes its audit row.
func (s *Store) Approve(ctx context.Context, iss domain.Issuer, ten domain.Tenant, name domain.QualifiedName, hash domain.SkillHash, policy domain.Policy, by string, at time.Time, selfApprove bool) (domain.Version, error) {
	if err := domain.ValidateTenantFor(name, ten); err != nil {
		return domain.Version{}, errValidation
	}
	at = domain.CanonicalTime(at)
	var maxLevel int16
	switch policy.MaxClassification.Level {
	case domain.LevelPublic:
		maxLevel = 0
	case domain.LevelInternal:
		maxLevel = 1
	case domain.LevelConfidential:
		maxLevel = 2
	case domain.LevelRestricted:
		maxLevel = 3
	default:
		return domain.Version{}, errValidation
	}
	requiresLocal := policy.RequiresLocalModel
	byPointer := stringPointer(by)
	var result domain.Version
	err := s.withTx(ctx, "approve version", func(ctx context.Context, q *db.Queries) error {
		row, err := q.ApproveVersion(ctx, db.ApproveVersionParams{
			MaxLevel: &maxLevel, MaxCompartments: nonNilStrings(policy.MaxClassification.Compartments),
			Tools: nonNilStrings(policy.Tools), RequiresLocalModel: &requiresLocal,
			By: byPointer, At: timestamp(at),
			Issuer: string(iss), Tenant: string(ten), Name: string(name), Hash: string(hash),
		})
		if err != nil {
			return decisionError(ctx, q, iss, ten, name, hash, "approve version", err)
		}
		result = versionFromDB(row)
		return insertAdminAudit(ctx, q, iss, ten, at, by, "approve", name, hash, "", nil, selfApprove)
	})
	if err != nil {
		return domain.Version{}, err
	}
	return result, nil
}

// Reject moves a pending version to rejected and writes its audit row.
func (s *Store) Reject(ctx context.Context, iss domain.Issuer, ten domain.Tenant, name domain.QualifiedName, hash domain.SkillHash, by string, at time.Time) (domain.Version, error) {
	if err := domain.ValidateTenantFor(name, ten); err != nil {
		return domain.Version{}, errValidation
	}
	at = domain.CanonicalTime(at)
	var result domain.Version
	err := s.withTx(ctx, "reject version", func(ctx context.Context, q *db.Queries) error {
		row, err := q.RejectVersion(ctx, db.RejectVersionParams{
			By: stringPointer(by), At: timestamp(at),
			Issuer: string(iss), Tenant: string(ten), Name: string(name), Hash: string(hash),
		})
		if err != nil {
			return decisionError(ctx, q, iss, ten, name, hash, "reject version", err)
		}
		result = versionFromDB(row)
		return insertAdminAudit(ctx, q, iss, ten, at, by, "reject", name, hash, "", nil, false)
	})
	if err != nil {
		return domain.Version{}, err
	}
	return result, nil
}

// Retire moves an approved version to retired and writes its audit row.
func (s *Store) Retire(ctx context.Context, iss domain.Issuer, ten domain.Tenant, name domain.QualifiedName, hash domain.SkillHash, by string, at time.Time) (domain.Version, error) {
	if err := domain.ValidateTenantFor(name, ten); err != nil {
		return domain.Version{}, errValidation
	}
	at = domain.CanonicalTime(at)
	var result domain.Version
	err := s.withTx(ctx, "retire version", func(ctx context.Context, q *db.Queries) error {
		row, err := q.RetireVersion(ctx, db.RetireVersionParams{
			By: stringPointer(by), At: timestamp(at),
			Issuer: string(iss), Tenant: string(ten), Name: string(name), Hash: string(hash),
		})
		if err != nil {
			return decisionError(ctx, q, iss, ten, name, hash, "retire version", err)
		}
		result = versionFromDB(row)
		return insertAdminAudit(ctx, q, iss, ten, at, by, "retire", name, hash, "", nil, false)
	})
	if err != nil {
		return domain.Version{}, err
	}
	return result, nil
}

// ApplyStop advances one full target's sequence and writes the decision and
// audit row in the same transaction.
func (s *Store) ApplyStop(ctx context.Context, iss domain.Issuer, ten domain.Tenant, request store.StopRequest) (domain.Stop, error) {
	if !validStop(ten, request) {
		return domain.Stop{}, errValidation
	}
	decided := domain.CanonicalTime(request.Decided)
	var result domain.Stop
	err := s.withTx(ctx, "apply stop", func(ctx context.Context, q *db.Queries) error {
		row, err := q.ApplyStop(ctx, db.ApplyStopParams{
			Issuer: string(iss), Tenant: string(ten), Name: string(request.Target.Name),
			Hash: string(request.Target.Hash), Space: request.Target.Space,
			Action: string(request.Action), Reason: request.Reason, DecidedAt: timestamp(decided),
			DurationSeconds: int64(request.Duration / time.Second), DecidedBy: request.By,
		})
		if err != nil {
			return unavailable("apply stop")
		}
		result = stopFromDB(row)
		seq := row.Seq
		return insertAdminAudit(ctx, q, iss, ten, decided, request.By, row.Action, request.Target.Name, request.Target.Hash, "", &seq, false)
	})
	if err != nil {
		return domain.Stop{}, err
	}
	return result, nil
}

// StopsFor returns the current decision for every full target of one name.
func (s *Store) StopsFor(ctx context.Context, iss domain.Issuer, ten domain.Tenant, name domain.QualifiedName) ([]domain.Stop, error) {
	rows, err := s.queries.StopsFor(ctx, db.StopsForParams{Issuer: string(iss), Tenant: string(ten), Name: string(name)})
	if err != nil {
		return nil, unavailable("list stops")
	}
	result := make([]domain.Stop, len(rows))
	for i, row := range rows {
		result[i] = stopFromDB(row)
	}
	return result, nil
}

// EnrollPublisherKey stores or reactivates one issuer's public key.
func (s *Store) EnrollPublisherKey(ctx context.Context, iss domain.Issuer, pub ed25519.PublicKey, by string, at time.Time) (domain.PublisherKeyID, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", errValidation
	}
	at = domain.CanonicalTime(at)
	id := domain.PublisherKeyIDOf(pub)
	err := s.withTx(ctx, "enroll publisher key", func(ctx context.Context, q *db.Queries) error {
		if _, err := q.EnrollPublisherKey(ctx, db.EnrollPublisherKeyParams{
			Issuer: string(iss), KeyID: string(id), PublicKey: pub, EnrolledBy: by, EnrolledAt: timestamp(at),
		}); err != nil {
			return unavailable("enroll publisher key")
		}
		return insertAdminAudit(ctx, q, iss, "", at, by, "key_enroll", "", "", id, nil, false)
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// RevokePublisherKey makes an active key unavailable to new signatures.
func (s *Store) RevokePublisherKey(ctx context.Context, iss domain.Issuer, id domain.PublisherKeyID, by string, at time.Time) error {
	at = domain.CanonicalTime(at)
	return s.withTx(ctx, "revoke publisher key", func(ctx context.Context, q *db.Queries) error {
		if _, err := q.RevokePublisherKey(ctx, db.RevokePublisherKeyParams{
			By: stringPointer(by), At: timestamp(at), Issuer: string(iss), KeyID: string(id),
		}); err != nil {
			return versionQueryError("revoke publisher key", err)
		}
		return insertAdminAudit(ctx, q, iss, "", at, by, "key_revoke", "", "", id, nil, false)
	})
}

// PublisherKey returns an active key only from its own issuer.
func (s *Store) PublisherKey(ctx context.Context, iss domain.Issuer, id domain.PublisherKeyID) (ed25519.PublicKey, error) {
	row, err := s.queries.PublisherKey(ctx, db.PublisherKeyParams{Issuer: string(iss), KeyID: string(id)})
	if err != nil {
		return nil, versionQueryError("read publisher key", err)
	}
	if len(row.PublicKey) != ed25519.PublicKeySize {
		return nil, unavailable("read publisher key")
	}
	return ed25519.PublicKey(append([]byte(nil), row.PublicKey...)), nil
}

// Usable chooses the latest approved version before visibility, stop and
// policy filters, so excluding a latest version never revives an older one.
func (s *Store) Usable(ctx context.Context, query store.UsableQuery) ([]domain.Version, int, error) {
	if query.Caller.Tenant == "" {
		return nil, 0, errValidation
	}
	var runLevel int16
	switch query.RunState.Label.Level {
	case domain.LevelPublic:
		runLevel = 0
	case domain.LevelInternal:
		runLevel = 1
	case domain.LevelConfidential:
		runLevel = 2
	case domain.LevelRestricted:
		runLevel = 3
	default:
		return nil, 0, errValidation
	}
	rows, err := s.queries.UsableVersions(ctx, db.UsableVersionsParams{
		Issuer: string(query.Issuer), Tenant: string(query.Caller.Tenant),
		Space: query.Caller.Space, Sub: query.Caller.Sub, Now: timestamp(query.Now),
		RunLevel: &runLevel, RunCompartments: nonNilStrings(query.RunState.Label.Compartments),
		RunModel: query.RunState.Model,
	})
	if err != nil {
		return nil, 0, unavailable("list usable versions")
	}
	versions := versionsFromDB(rows)
	total := len(versions)
	if query.Limit > 0 && len(versions) > query.Limit {
		versions = versions[:query.Limit]
	}
	return versions, total, nil
}

// Search applies the usable filter, OR full-text candidate matching and
// globally normalized rank ordering before offset and limit pagination.
func (s *Store) Search(ctx context.Context, query store.SearchQuery) ([]store.ScoredVersion, error) {
	if query.Caller.Tenant == "" || query.Offset < 0 {
		return nil, errValidation
	}
	versions, _, err := s.Usable(ctx, store.UsableQuery{
		Issuer: query.Issuer, Caller: query.Caller, RunState: query.RunState, Now: query.Now,
	})
	if err != nil {
		return nil, err
	}
	if len(versions) == 0 {
		return []store.ScoredVersion{}, nil
	}
	rows, err := s.queries.SearchVersions(ctx, db.SearchVersionsParams{
		Issuer: string(query.Issuer), Tenant: string(query.Caller.Tenant), Query: query.Query,
	})
	if err != nil {
		return nil, unavailable("search versions")
	}
	ranks := make(map[[4]string]float32, len(rows))
	for _, row := range rows {
		ranks[[4]string{row.Issuer, row.Tenant, row.Name, row.Hash}] = row.Rank
	}
	scored := make([]store.ScoredVersion, 0, len(versions))
	top := float32(0)
	for _, version := range versions {
		key := [4]string{string(version.Issuer), string(version.Tenant), string(version.Name), string(version.Hash)}
		rank, ok := ranks[key]
		if !ok {
			continue
		}
		scored = append(scored, store.ScoredVersion{Version: version, Score: rank})
		if rank > top {
			top = rank
		}
	}
	if top == 0 {
		return []store.ScoredVersion{}, nil
	}
	for i := range scored {
		scored[i].Score /= top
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
	scored = scored[query.Offset:]
	if query.Limit > 0 && len(scored) > query.Limit {
		scored = scored[:query.Limit]
	}
	return scored, nil
}

// AppendDeliveryAudit records a delivery decision without query content.
func (s *Store) AppendDeliveryAudit(ctx context.Context, entry store.DeliveryAudit) error {
	if entry.Refs < 0 || entry.Hits < 0 || int64(entry.Refs) > math.MaxInt32 || int64(entry.Hits) > math.MaxInt32 {
		return errValidation
	}
	err := s.queries.InsertDeliveryAudit(ctx, db.InsertDeliveryAuditParams{
		Issuer: string(entry.Issuer), At: timestamp(entry.At), Deployment: entry.Deployment,
		Tenant: string(entry.Tenant), Sub: entry.Sub, Thread: entry.Thread, Mjti: entry.MJTI,
		Jti: entry.JTI, Scope: entry.Scope, Method: entry.Method,
		SkillName: string(entry.SkillName), SkillHash: string(entry.SkillHash),
		Refs: int32(entry.Refs), Hits: int32(entry.Hits), Outcome: entry.Outcome,
	})
	if err != nil {
		return unavailable("append delivery audit")
	}
	return nil
}

// AdminAudit returns one issuer's audit stream ordered by time and insertion.
func (s *Store) AdminAudit(ctx context.Context, iss domain.Issuer) ([]store.AdminAuditEntry, error) {
	rows, err := s.queries.AdminAudit(ctx, string(iss))
	if err != nil {
		return nil, unavailable("read admin audit")
	}
	result := make([]store.AdminAuditEntry, len(rows))
	for i, row := range rows {
		seq := int64(0)
		if row.Seq != nil {
			seq = *row.Seq
		}
		result[i] = store.AdminAuditEntry{
			ID: row.ID, Issuer: domain.Issuer(row.Issuer), Tenant: domain.Tenant(row.Tenant),
			At: domain.CanonicalTime(row.At.Time), Admin: row.Admin, Action: row.Action,
			SkillName: domain.QualifiedName(row.SkillName), SkillHash: domain.SkillHash(row.SkillHash),
			KeyID: domain.PublisherKeyID(row.KeyID), Seq: seq, SelfApprove: row.SelfApprove,
		}
	}
	return result, nil
}

// DeliveryAudits returns one issuer's delivery audit stream.
func (s *Store) DeliveryAudits(ctx context.Context, iss domain.Issuer) ([]store.DeliveryAudit, error) {
	rows, err := s.queries.DeliveryAudits(ctx, string(iss))
	if err != nil {
		return nil, unavailable("read delivery audit")
	}
	result := make([]store.DeliveryAudit, len(rows))
	for i, row := range rows {
		result[i] = store.DeliveryAudit{
			Issuer: domain.Issuer(row.Issuer), At: domain.CanonicalTime(row.At.Time),
			Tenant: domain.Tenant(row.Tenant), Deployment: row.Deployment, Sub: row.Sub,
			Thread: row.Thread, MJTI: row.Mjti, JTI: row.Jti, Scope: row.Scope, Method: row.Method,
			SkillName: domain.QualifiedName(row.SkillName), SkillHash: domain.SkillHash(row.SkillHash),
			Refs: int(row.Refs), Hits: int(row.Hits), Outcome: row.Outcome,
		}
	}
	return result, nil
}

// Ping verifies database availability.
func (s *Store) Ping(ctx context.Context) error {
	if err := s.pool.Ping(ctx); err != nil {
		return unavailable("ping")
	}
	return nil
}

func (s *Store) withTx(ctx context.Context, operation string, fn func(context.Context, *db.Queries) error) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return unavailable(operation)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(ctx, s.queries.WithTx(tx)); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return unavailable(operation)
	}
	return nil
}

func insertAdminAudit(ctx context.Context, q *db.Queries, iss domain.Issuer, ten domain.Tenant, at time.Time, admin, action string, name domain.QualifiedName, hash domain.SkillHash, keyID domain.PublisherKeyID, seq *int64, selfApprove bool) error {
	if err := q.InsertAdminAudit(ctx, db.InsertAdminAuditParams{
		Issuer: string(iss), Tenant: string(ten), At: timestamp(at), Admin: admin, Action: action,
		SkillName: string(name), SkillHash: string(hash), KeyID: string(keyID), Seq: seq, SelfApprove: selfApprove,
	}); err != nil {
		return unavailable("write admin audit")
	}
	return nil
}

func decisionError(ctx context.Context, q *db.Queries, iss domain.Issuer, ten domain.Tenant, name domain.QualifiedName, hash domain.SkillHash, operation string, err error) error {
	if !errors.Is(err, pgx.ErrNoRows) {
		return unavailable(operation)
	}
	_, getErr := q.GetVersion(ctx, versionParams(iss, ten, name, hash))
	if getErr == nil {
		return store.ErrConflict
	}
	if errors.Is(getErr, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	return unavailable(operation)
}

func versionParams(iss domain.Issuer, ten domain.Tenant, name domain.QualifiedName, hash domain.SkillHash) db.GetVersionParams {
	return db.GetVersionParams{Issuer: string(iss), Tenant: string(ten), Name: string(name), Hash: string(hash)}
}

func versionQueryError(operation string, err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	return unavailable(operation)
}

func versionsFromDB(rows []db.ApphostSkillVersion) []domain.Version {
	result := make([]domain.Version, len(rows))
	for i, row := range rows {
		result[i] = versionFromDB(row)
	}
	return result
}

func versionFromDB(row db.ApphostSkillVersion) domain.Version {
	version := domain.Version{
		Issuer: domain.Issuer(row.Issuer), Tenant: domain.Tenant(row.Tenant),
		Name: domain.QualifiedName(row.Name), Hash: domain.SkillHash(row.Hash),
		State: domain.VersionState(row.State), Description: row.Description,
		Tags: nonNilStrings(row.Tags), SkillMD: row.SkillMd, BlobKey: row.BlobKey,
		SizeBytes: row.SizeBytes, PublishedBy: row.PublishedBy,
		PublisherKeyID: domain.PublisherKeyID(row.PublisherKeyID),
		Signature:      append([]byte(nil), row.Signature...), PublishedAt: domain.CanonicalTime(row.PublishedAt.Time),
		ApprovedBy: pointerValue(row.ApprovedBy), DecidedBy: pointerValue(row.DecidedBy),
	}
	if row.ApprovedAt.Valid {
		version.ApprovedAt = domain.CanonicalTime(row.ApprovedAt.Time)
	}
	if row.DecidedAt.Valid {
		version.DecidedAt = domain.CanonicalTime(row.DecidedAt.Time)
	}
	if row.MaxLevel != nil && row.RequiresLocalModel != nil && row.ApprovedAt.Valid {
		version.Policy = &domain.Policy{
			MaxClassification: domain.Label{Level: domain.Level(*row.MaxLevel), Compartments: nonNilStrings(row.MaxCompartments)},
			Tools:             nonNilStrings(row.Tools), RequiresLocalModel: *row.RequiresLocalModel,
		}
	}
	return version
}

func stopFromDB(row db.ApphostStop) domain.Stop {
	return domain.Stop{
		Issuer: domain.Issuer(row.Issuer), Tenant: domain.Tenant(row.Tenant),
		Target: domain.StopTarget{Name: domain.QualifiedName(row.Name), Hash: domain.SkillHash(row.Hash), Space: row.Space},
		Action: domain.StopAction(row.Action), Seq: row.Seq, Reason: row.Reason,
		Decided: domain.CanonicalTime(row.DecidedAt.Time), Duration: time.Duration(row.DurationSeconds) * time.Second,
		DecidedBy: row.DecidedBy,
	}
}

func validStop(ten domain.Tenant, request store.StopRequest) bool {
	if domain.ValidateTenantFor(request.Target.Name, ten) != nil {
		return false
	}
	if request.Action != domain.ActionStop && request.Action != domain.ActionResume {
		return false
	}
	if request.Duration < 0 || request.Duration > domain.MaxStopDuration {
		return false
	}
	if request.Action == domain.ActionStop {
		reason := []rune(request.Reason)
		return len(reason) > 0 && len(reason) <= domain.MaxReasonChars
	}
	return true
}

func timestamp(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: domain.CanonicalTime(t), Valid: true}
}

func nonNilStrings(values []string) []string {
	return append([]string{}, values...)
}

func stringPointer(value string) *string {
	cloned := value
	return &cloned
}

func pointerValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func unavailable(operation string) error {
	return fmt.Errorf("apphost/postgres: %s: %w", operation, store.ErrUnavailable)
}

var _ store.Store = (*Store)(nil)
