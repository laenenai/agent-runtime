package registry_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/registry"
)

const (
	vectorIssuer    = domain.Issuer("https://hdm.apphost.example.eu")
	vectorTenant    = domain.Tenant("tenant-a")
	vectorOrgName   = domain.QualifiedName("org/invoice-reader")
	vectorHash      = domain.SkillHash("sha256:76fa5a5aa2d747e6b47dab38c428eaabc9e4848b647d9e67930f02cb90c2b273")
	vectorSeedHex   = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	vectorSignature = "Xp2Wo4lY3JcPXVlGQsVyKpvuPMlzniIB4Trg2Et_eKleb8Dq24l_D98TlvQ7JQf6BKassdIc6Yj0smvApKELBg"
)

func vectorPrivateKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	seed, err := hex.DecodeString(vectorSeedHex)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("invalid RFC 8032 test seed: %v", err)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func TestPublishMessageVector(t *testing.T) {
	message := registry.PublishMessage(vectorIssuer, vectorTenant, vectorOrgName, vectorHash)
	if len(message) != 150 {
		t.Errorf("message length = %d, want 150", len(message))
	}
	const wantHex = "617070686f73742d7075626c6973682d76310a68747470733a2f2f68646d2e617070686f73742e6578616d706c652e65750a74656e616e742d610a6f72672f696e766f6963652d7265616465720a7368613235363a373666613561356161326437343765366234376461623338633432386561616263396534383438623634376439653637393330663032636239306332623237330a"
	if got := hex.EncodeToString(message); got != wantHex {
		t.Errorf("message hex = %s, want %s", got, wantHex)
	}

	privateKey := vectorPrivateKey(t)
	signature := ed25519.Sign(privateKey, message)
	if got := base64.RawURLEncoding.EncodeToString(signature); got != vectorSignature {
		t.Errorf("signature = %s, want %s", got, vectorSignature)
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	if !registry.VerifyPublish(publicKey, vectorIssuer, vectorTenant, vectorOrgName, vectorHash, signature) {
		t.Fatal("VerifyPublish refused the valid vector")
	}
	if registry.VerifyPublish(publicKey, vectorIssuer, vectorTenant, "org/invoice-readers", vectorHash, signature) {
		t.Error("VerifyPublish accepted a signature over another name")
	}
	if registry.VerifyPublish(publicKey, vectorIssuer, "tenant-b", vectorOrgName, vectorHash, signature) {
		t.Error("VerifyPublish accepted a signature over another tenant")
	}
}

func TestPublishMessageVectorPlatform(t *testing.T) {
	name := domain.QualifiedName("platform/invoice-reader")
	message := registry.PublishMessage(vectorIssuer, "", name, vectorHash)
	if len(message) != 147 {
		t.Errorf("message length = %d, want 147", len(message))
	}
	const wantHex = "617070686f73742d7075626c6973682d76310a68747470733a2f2f68646d2e617070686f73742e6578616d706c652e65750a0a706c6174666f726d2f696e766f6963652d7265616465720a7368613235363a373666613561356161326437343765366234376461623338633432386561616263396534383438623634376439653637393330663032636239306332623237330a"
	if got := hex.EncodeToString(message); got != wantHex {
		t.Errorf("message hex = %s, want %s", got, wantHex)
	}
	const wantSignature = "87Cnyef_mDJ6aQB8pES-y9P2TsHQtElqh-W1_9AVDR9jKkOznoyA2TtMx2KOFwqzgCnwa3hrpk6C3W-2AA1GAw"
	privateKey := vectorPrivateKey(t)
	signature := ed25519.Sign(privateKey, message)
	if got := base64.RawURLEncoding.EncodeToString(signature); got != wantSignature {
		t.Errorf("signature = %s, want %s", got, wantSignature)
	}
	if !registry.VerifyPublish(privateKey.Public().(ed25519.PublicKey), vectorIssuer, "", name, vectorHash, signature) {
		t.Fatal("VerifyPublish refused the valid platform vector")
	}
}
