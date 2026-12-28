// Package store declares apphost's issuer-qualified storage port. The
// storetest suite is authoritative for its tenant and stop semantics.
package store

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/laenenai/agent-runtime/apphost/domain"
)

// Stable storage failure categories.
var (
	ErrNotFound    = errors.New("apphost/store: not found")
	ErrConflict    = errors.New("apphost/store: state conflict")
	ErrUnavailable = errors.New("apphost/store: unavailable")
)

// NewVersion is the content and identity of a pending version.
type NewVersion struct {
	Issuer         domain.Issuer
	Tenant         domain.Tenant
	Name           domain.QualifiedName
	Hash           domain.SkillHash
	Description    string
	Tags           []string
	SkillMD        string
	BlobKey        string
	SizeBytes      int64
	PublisherKeyID domain.PublisherKeyID
	Signature      []byte
	PublishedBy    string
	PublishedAt    time.Time
}

// StopRequest is one full-target stop/resume decision.
type StopRequest struct {
	Target   domain.StopTarget
	Action   domain.StopAction
	Reason   string
	Duration time.Duration
	By       string
	Decided  time.Time
}

// UsableQuery selects versions by issuer, tenant and run state.
type UsableQuery struct {
	Issuer   domain.Issuer
	Caller   domain.Caller
	RunState domain.RunState
	Now      time.Time
	Limit    int
}

// SearchQuery selects matching versions by issuer, tenant and run state.
type SearchQuery struct {
	Issuer   domain.Issuer
	Caller   domain.Caller
	RunState domain.RunState
	Now      time.Time
	Query    string
	Limit    int
	Offset   int
}

// ScoredVersion is a search result relative to the best match.
type ScoredVersion struct {
	Version domain.Version
	Score   float32
}

// AdminAuditEntry records one registry admin mutation.
type AdminAuditEntry struct {
	ID          int64
	Issuer      domain.Issuer
	Tenant      domain.Tenant
	At          time.Time
	Admin       string
	Action      string
	SkillName   domain.QualifiedName
	SkillHash   domain.SkillHash
	KeyID       domain.PublisherKeyID
	Seq         int64
	SelfApprove bool
}

// DeliveryAudit is one delivery decision; no field can carry search text.
type DeliveryAudit struct {
	Issuer     domain.Issuer
	At         time.Time
	Tenant     domain.Tenant
	Deployment string
	Sub        string
	Thread     string
	MJTI       string
	JTI        string
	Scope      string
	Method     string
	SkillName  domain.QualifiedName
	SkillHash  domain.SkillHash
	Refs       int
	Hits       int
	Outcome    string
}

// DeliveryOutcomes is the closed set of delivery-audit outcomes accepted by
// every store adapter. Postgres migrations name this list as the SQL counterpart.
var DeliveryOutcomes = []string{"ok", "invalid_argument", "rate_limited", "not_found", "skill_stopped", "internal", "write_failed"}

// Store is the complete apphost registry and audit port.
type Store interface {
	CreateVersion(context.Context, NewVersion) (domain.Version, bool, error)
	GetVersion(context.Context, domain.Issuer, domain.Tenant, domain.QualifiedName, domain.SkillHash) (domain.Version, error)
	ListVersions(context.Context, domain.Issuer, domain.Tenant, domain.QualifiedName) ([]domain.Version, error)
	Approve(context.Context, domain.Issuer, domain.Tenant, domain.QualifiedName, domain.SkillHash, domain.Policy, string, time.Time, bool) (domain.Version, error)
	Reject(context.Context, domain.Issuer, domain.Tenant, domain.QualifiedName, domain.SkillHash, string, time.Time) (domain.Version, error)
	Retire(context.Context, domain.Issuer, domain.Tenant, domain.QualifiedName, domain.SkillHash, string, time.Time) (domain.Version, error)
	ApplyStop(context.Context, domain.Issuer, domain.Tenant, StopRequest) (domain.Stop, error)
	StopsFor(context.Context, domain.Issuer, domain.Tenant, domain.QualifiedName) ([]domain.Stop, error)
	EnrollPublisherKey(context.Context, domain.Issuer, ed25519.PublicKey, string, time.Time) (domain.PublisherKeyID, error)
	RevokePublisherKey(context.Context, domain.Issuer, domain.PublisherKeyID, string, time.Time) error
	PublisherKey(context.Context, domain.Issuer, domain.PublisherKeyID) (ed25519.PublicKey, error)
	Usable(context.Context, UsableQuery) ([]domain.Version, int, error)
	Search(context.Context, SearchQuery) ([]ScoredVersion, error)
	AppendDeliveryAudit(context.Context, DeliveryAudit) error
	AdminAudit(context.Context, domain.Issuer) ([]AdminAuditEntry, error)
	DeliveryAudits(context.Context, domain.Issuer) ([]DeliveryAudit, error)
	Ping(context.Context) error
}
