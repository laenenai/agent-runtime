// Package domain defines apphost's validated contract types and invariants.
package domain

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

// Shared contract limits for descriptions, tags, tools and refusal reasons.
const (
	MaxDescriptionChars = 1024
	MaxTags             = 16
	MaxTagChars         = 64
	MaxTools            = 32
	MaxReasonChars      = 200
)

var (
	qualifiedNamePattern = regexp.MustCompile(`^(platform|org|space/spc_[0-9A-HJKMNP-TV-Z]{26}|personal/idn_[0-9A-HJKMNP-TV-Z]{26})/[a-z0-9][a-z0-9._-]{0,62}$`)
	skillHashPattern     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	tenantPattern        = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
)

// Tenant is an opaque contract tenant claim. Its zero value is reserved as
// the platform sentinel; ParseTenant never returns it for real input.
type Tenant string

// ParseTenant validates a non-empty opaque tenant id without echoing input.
func ParseTenant(raw string) (Tenant, error) {
	if !tenantPattern.MatchString(raw) {
		return "", errors.New("apphost/domain: invalid tenant")
	}
	return Tenant(raw), nil
}

// Issuer is an app issuer HTTPS origin.
type Issuer string

// ParseIssuer validates an HTTPS origin without echoing the URL.
func ParseIssuer(raw string) (Issuer, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Opaque != "" || u.User != nil ||
		u.EscapedPath() != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return "", errors.New("apphost/domain: invalid issuer")
	}
	return Issuer(u.String()), nil
}

// QualifiedName is a contract-qualified skill name.
type QualifiedName string

// NameLevel is a qualified name's visibility level.
type NameLevel string

// Qualified-name levels.
const (
	NamePlatform NameLevel = "platform"
	NameOrg      NameLevel = "org"
	NameSpace    NameLevel = "space"
	NamePersonal NameLevel = "personal"
)

// ParseQualifiedName validates a qualified name without echoing input.
func ParseQualifiedName(raw string) (QualifiedName, error) {
	if len(raw) > 128 || !qualifiedNamePattern.MatchString(raw) {
		return "", errors.New("apphost/domain: invalid qualified name")
	}
	return QualifiedName(raw), nil
}

// Level returns the visibility level and scoped space/personal id, if any.
func (n QualifiedName) Level() (NameLevel, string) {
	raw := string(n)
	prefix, _, _ := strings.Cut(raw, "/")
	switch prefix {
	case "platform":
		return NamePlatform, ""
	case "org":
		return NameOrg, ""
	case "space":
		rest := strings.TrimPrefix(raw, "space/")
		id, _, _ := strings.Cut(rest, "/")
		return NameSpace, id
	case "personal":
		rest := strings.TrimPrefix(raw, "personal/")
		id, _, _ := strings.Cut(rest, "/")
		return NamePersonal, id
	}
	return "", ""
}

// SkillHash is a SHA-256 skill hash v1.
type SkillHash string

// ParseSkillHash validates the sha256 prefix and 64 lowercase hex characters.
func ParseSkillHash(raw string) (SkillHash, error) {
	if !skillHashPattern.MatchString(raw) {
		return "", errors.New("apphost/domain: invalid skill hash")
	}
	return SkillHash(raw), nil
}

// Hex returns the digest without the sha256: prefix.
func (h SkillHash) Hex() string { return strings.TrimPrefix(string(h), "sha256:") }

// ValidateTenantFor enforces the platform sentinel versus scoped tenant rule.
func ValidateTenantFor(n QualifiedName, t Tenant) error {
	level, _ := n.Level()
	if (level == NamePlatform && t != "") || (level != NamePlatform && t == "") {
		return errors.New("apphost/domain: tenant does not match qualified name level")
	}
	return nil
}
