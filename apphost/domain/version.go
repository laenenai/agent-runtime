package domain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// VersionState is one version's review lifecycle state.
type VersionState string

// Version lifecycle states.
const (
	VersionPending  VersionState = "pending"
	VersionApproved VersionState = "approved"
	VersionRejected VersionState = "rejected"
	VersionRetired  VersionState = "retired"
)

// Version is one stored bundle version and its approval policy.
type Version struct {
	Issuer         Issuer
	Tenant         Tenant
	Name           QualifiedName
	Hash           SkillHash
	State          VersionState
	Description    string
	Tags           []string
	SkillMD        string
	BlobKey        string
	SizeBytes      int64
	PublishedBy    string
	PublisherKeyID PublisherKeyID
	Signature      []byte
	PublishedAt    time.Time
	Policy         *Policy
	ApprovedBy     string
	ApprovedAt     time.Time
	DecidedBy      string
	DecidedAt      time.Time
}

// PublisherKeyID identifies an enrolled publisher key by its short digest.
type PublisherKeyID string

// PublisherKeyIDOf derives pk_ plus the first 32 lowercase digest hex chars.
func PublisherKeyIDOf(pub ed25519.PublicKey) PublisherKeyID {
	digest := sha256.Sum256(pub)
	return PublisherKeyID("pk_" + hex.EncodeToString(digest[:16]))
}
