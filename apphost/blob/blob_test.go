package blob_test

import (
	"regexp"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/sdk/go/core"
)

const issuerHDM = domain.Issuer("https://hdm.apphost.example.eu")

// fixture01Hash is the 01-minimal fixture's hash in the contract's
// expected.json.
const fixture01Hash = "sha256:76fa5a5aa2d747e6b47dab38c428eaabc9e4848b647d9e67930f02cb90c2b273"

// keyShape pins the only path shape a key can have: two fixed components
// under bundles/v1, both derived, neither caller-controlled beyond the
// validated issuer and hash.
var keyShape = regexp.MustCompile(`^bundles/v1/ap_[0-9a-f]{32}/[0-9a-f]{64}\.tar\.gz$`)

func TestKeyForFormat(t *testing.T) {
	hash, err := domain.ParseSkillHash(fixture01Hash)
	if err != nil {
		t.Fatal(err)
	}
	key := blob.KeyFor(issuerHDM, hash)
	want := "bundles/v1/" + core.AppKey("https://hdm.apphost.example.eu") +
		"/76fa5a5aa2d747e6b47dab38c428eaabc9e4848b647d9e67930f02cb90c2b273.tar.gz"
	if key.String() != want {
		t.Errorf("KeyFor(...).String() = %q, want %q", key.String(), want)
	}
	if !keyShape.MatchString(key.String()) {
		t.Errorf("key %q does not match the fixed key shape", key.String())
	}
}

func TestKeyForRefusesInvalidInput(t *testing.T) {
	validHash, err := domain.ParseSkillHash(fixture01Hash)
	if err != nil {
		t.Fatal(err)
	}
	if key := blob.KeyFor(issuerHDM, validHash); key == (blob.Key{}) {
		t.Fatal("KeyFor refused a valid issuer and hash")
	}
	for name, tc := range map[string]struct {
		iss  domain.Issuer
		hash domain.SkillHash
	}{
		"http issuer":           {iss: "http://hdm.apphost.example.eu", hash: validHash},
		"issuer with path":      {iss: "https://hdm.example/x", hash: validHash},
		"empty issuer":          {iss: "", hash: validHash},
		"uppercase hex hash":    {iss: issuerHDM, hash: "sha256:76FA5A5AA2D747E6B47DAB38C428EAABC9E4848B647D9E67930F02CB90C2B273"},
		"short hash":            {iss: issuerHDM, hash: "sha256:76fa5a"},
		"traversal hash":        {iss: issuerHDM, hash: "sha256:../../etc/passwd"},
		"hash without prefix":   {iss: issuerHDM, hash: "76fa5a5aa2d747e6b47dab38c428eaabc9e4848b647d9e67930f02cb90c2b273"},
		"hash with new segment": {iss: issuerHDM, hash: "sha256:76fa/x"},
	} {
		t.Run(name, func(t *testing.T) {
			if key := blob.KeyFor(tc.iss, tc.hash); key != (blob.Key{}) {
				t.Errorf("KeyFor accepted invalid input: %q", key.String())
			}
		})
	}
}
