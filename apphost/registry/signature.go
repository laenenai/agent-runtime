// Package registry implements the detached publisher-signature framing used
// by apphost's administrative registry operations.
package registry

import (
	"crypto/ed25519"

	"github.com/laenenai/agent-runtime/apphost/domain"
)

// PublishDomain domain-separates publisher signatures from every other signed
// object in the system.
const PublishDomain = "apphost-publish-v1"

// PublishMessage returns the exact byte string signed by a publisher. The
// tenant line is empty for platform names; validated tenant strings cannot
// contain newlines, so the five fields are unambiguously framed.
func PublishMessage(iss domain.Issuer, ten domain.Tenant, n domain.QualifiedName, h domain.SkillHash) []byte {
	return []byte(PublishDomain + "\n" + string(iss) + "\n" + string(ten) + "\n" + string(n) + "\n" + string(h) + "\n")
}

// VerifyPublish verifies one detached Ed25519 signature over the caller's exact
// issuer, tenant scope, qualified name and computed skill hash.
func VerifyPublish(pub ed25519.PublicKey, iss domain.Issuer, ten domain.Tenant, n domain.QualifiedName, h domain.SkillHash, sig []byte) bool {
	return len(pub) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, PublishMessage(iss, ten, n, h), sig)
}
