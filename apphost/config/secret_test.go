package config_test

import (
	"testing"

	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	"github.com/laenenai/agent-runtime/apphost/config"
)

func TestDSNNoSecretLeaksInAnyRendering(t *testing.T) {
	material := []byte("postgres://user:canary-password@db.invalid/private")
	dsn := config.NewDSN(string(material))
	if got := dsn.Reveal(); got != string(material) {
		t.Fatalf("Reveal returned a different DSN")
	}
	apphosttest.NoSecretLeaksInAnyRendering(t, dsn, material)
	apphosttest.RendersOnlyARedactionMarker(t, dsn)
}

func TestS3CredentialsNoSecretLeaksInAnyRendering(t *testing.T) {
	access := []byte("access-canary-9d37f2")
	secret := []byte("secret-canary-q81x6m")
	credentials := config.NewS3Credentials(string(access), string(secret))
	if credentials.AccessKeyID() != string(access) || credentials.SecretAccessKey() != string(secret) {
		t.Fatal("credential accessors returned different values")
	}
	for _, material := range [][]byte{access, secret} {
		apphosttest.NoSecretLeaksInAnyRendering(t, credentials, material)
	}
	apphosttest.RendersOnlyARedactionMarker(t, credentials)
}

func TestConfigSettingsNoSecretLeaksInAnyRendering(t *testing.T) {
	material := []byte("postgres://user:settings-canary@db.invalid/private")
	settings := config.Settings{DatabaseURL: config.NewDSN(string(material))}
	apphosttest.NoSecretLeaksInAnyRendering(t, settings, material)
}
