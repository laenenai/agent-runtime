package config_test

import (
	"errors"
	"os"
	"strconv"
	"testing"

	"github.com/spf13/pflag"

	"github.com/laenenai/agent-runtime/apphost/config"
)

type flagSpec struct {
	name, env, def, envValue, flagValue string
	get                                 func(*config.Settings) string
}

var flagSpecs = []flagSpec{
	{name: "apps-file", env: "APPHOST_APPS_FILE", envValue: "env-apps.yaml", flagValue: "flag-apps.yaml", get: func(s *config.Settings) string { return s.AppsFile }},
	{name: "admins-file", env: "APPHOST_ADMINS_FILE", envValue: "env-admins.yaml", flagValue: "flag-admins.yaml", get: func(s *config.Settings) string { return s.AdminsFile }},
	{name: "database-url", env: "APPHOST_DATABASE_URL", envValue: "postgres://env.invalid/db", flagValue: "postgres://flag.invalid/db", get: func(s *config.Settings) string { return s.DatabaseURL.Reveal() }},
	{name: "listen", env: "APPHOST_LISTEN", def: ":8443", envValue: "127.0.0.1:18443", flagValue: "127.0.0.1:28443", get: func(s *config.Settings) string { return s.Listen }},
	{name: "admin-listen", env: "APPHOST_ADMIN_LISTEN", def: "127.0.0.1:9443", envValue: "127.0.0.1:19443", flagValue: "127.0.0.1:29443", get: func(s *config.Settings) string { return s.AdminListen }},
	{name: "health-listen", env: "APPHOST_HEALTH_LISTEN", def: "127.0.0.1:9090", envValue: "127.0.0.1:19090", flagValue: "127.0.0.1:29090", get: func(s *config.Settings) string { return s.HealthListen }},
	{name: "admin-tls-cert-file", env: "APPHOST_ADMIN_TLS_CERT_FILE", envValue: "env-admin.crt", flagValue: "flag-admin.crt", get: func(s *config.Settings) string { return s.AdminTLSCertFile }},
	{name: "admin-tls-key-file", env: "APPHOST_ADMIN_TLS_KEY_FILE", envValue: "env-admin.key", flagValue: "flag-admin.key", get: func(s *config.Settings) string { return s.AdminTLSKeyFile }},
	{name: "blob-backend", env: "APPHOST_BLOB_BACKEND", def: "s3", envValue: "fs", flagValue: "s3", get: func(s *config.Settings) string { return s.BlobBackend }},
	{name: "blob-dir", env: "APPHOST_BLOB_DIR", envValue: "env-blobs", flagValue: "flag-blobs", get: func(s *config.Settings) string { return s.BlobDir }},
	{name: "s3-endpoint", env: "APPHOST_S3_ENDPOINT", envValue: "env-s3.invalid", flagValue: "flag-s3.invalid", get: func(s *config.Settings) string { return s.S3Endpoint }},
	{name: "s3-bucket", env: "APPHOST_S3_BUCKET", envValue: "env-bucket", flagValue: "flag-bucket", get: func(s *config.Settings) string { return s.S3Bucket }},
	{name: "s3-region", env: "APPHOST_S3_REGION", envValue: "env-region", flagValue: "flag-region", get: func(s *config.Settings) string { return s.S3Region }},
	{name: "s3-credentials-file", env: "APPHOST_S3_CREDENTIALS_FILE", envValue: "env-s3.json", flagValue: "flag-s3.json", get: func(s *config.Settings) string { return s.S3CredentialsFile }},
	{name: "s3-insecure", env: "APPHOST_S3_INSECURE", def: "false", envValue: "true", flagValue: "false", get: func(s *config.Settings) string { return strconv.FormatBool(s.S3Insecure) }},
	{name: "page-token-key-file", env: "APPHOST_PAGE_TOKEN_KEY_FILE", envValue: "env-page.key", flagValue: "flag-page.key", get: func(s *config.Settings) string { return s.PageTokenKeyFile }},
	{name: "max-concurrent-bundles", env: "APPHOST_MAX_CONCURRENT_BUNDLES", def: "8", envValue: "9", flagValue: "10", get: func(s *config.Settings) string { return strconv.Itoa(s.MaxConcurrentBundles) }},
	{name: "ratelimit-max-keys", env: "APPHOST_RATELIMIT_MAX_KEYS", def: "100000", envValue: "100001", flagValue: "100002", get: func(s *config.Settings) string { return strconv.Itoa(s.RateLimitMaxKeys) }},
	{name: "production", env: "APPHOST_PRODUCTION", def: "false", envValue: "true", flagValue: "false", get: func(s *config.Settings) string { return strconv.FormatBool(s.Production) }},
	{name: "allow-self-approve", env: "APPHOST_ALLOW_SELF_APPROVE", def: "false", envValue: "true", flagValue: "false", get: func(s *config.Settings) string { return strconv.FormatBool(s.AllowSelfApprove) }},
	{name: "log-level", env: "APPHOST_LOG_LEVEL", def: "info", envValue: "debug", flagValue: "warn", get: func(s *config.Settings) string { return s.LogLevel }},
}

func unsetEnv(t *testing.T, key string) {
	t.Helper()
	old, present := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if present {
			_ = os.Setenv(key, old)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

func TestEveryFlagHasEnv(t *testing.T) {
	if len(flagSpecs) != 21 {
		t.Fatalf("specification table has %d entries, want exactly 21", len(flagSpecs))
	}
	for _, spec := range flagSpecs {
		unsetEnv(t, spec.env)
	}
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	config.Bind(fs)
	got := map[string]bool{}
	fs.VisitAll(func(flag *pflag.Flag) { got[flag.Name] = true })
	if len(got) != len(flagSpecs) {
		t.Errorf("registered flags = %v, want exactly the 21 flag/env pairs", got)
	}
	for _, spec := range flagSpecs {
		if spec.env == "" {
			t.Errorf("--%s has no paired environment variable", spec.name)
		}
		if !got[spec.name] {
			t.Errorf("--%s (%s) is not registered", spec.name, spec.env)
		}
	}
}

func TestFlagOverridesEnvOverridesDefault(t *testing.T) {
	for _, spec := range flagSpecs {
		t.Run(spec.name, func(t *testing.T) {
			t.Run("default", func(t *testing.T) {
				unsetEnv(t, spec.env)
				fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
				settings := config.Bind(fs)
				if err := fs.Parse(nil); err != nil {
					t.Fatal(err)
				}
				if got := spec.get(settings); got != spec.def {
					t.Errorf("default = %q, want %q", got, spec.def)
				}
			})
			t.Run("environment", func(t *testing.T) {
				t.Setenv(spec.env, spec.envValue)
				fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
				settings := config.Bind(fs)
				if err := fs.Parse(nil); err != nil {
					t.Fatal(err)
				}
				if got := spec.get(settings); got != spec.envValue {
					t.Errorf("environment value = %q, want %q", got, spec.envValue)
				}
			})
			t.Run("flag", func(t *testing.T) {
				t.Setenv(spec.env, spec.envValue)
				fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
				settings := config.Bind(fs)
				args := []string{"--" + spec.name, spec.flagValue}
				if spec.name == "production" || spec.name == "allow-self-approve" || spec.name == "s3-insecure" {
					args = []string{"--" + spec.name + "=" + spec.flagValue}
				}
				if err := fs.Parse(args); err != nil {
					t.Fatal(err)
				}
				if got := spec.get(settings); got != spec.flagValue {
					t.Errorf("flag value = %q, want %q (must override environment)", got, spec.flagValue)
				}
			})
		})
	}
}

func TestConfigValidate(t *testing.T) {
	valid := config.Settings{
		AppsFile: "apps.yaml", AdminsFile: "admins.yaml", BlobBackend: "s3",
		MaxConcurrentBundles: 8, RateLimitMaxKeys: 100000,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid lab settings: %v", err)
	}
	production := valid
	production.Production = true
	production.PageTokenKeyFile = "page.key"
	production.AdminTLSCertFile = "admin.crt"
	production.AdminTLSKeyFile = "admin.key"
	if err := production.Validate(); err != nil {
		t.Fatalf("complete production settings: %v", err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*config.Settings)
	}{
		{name: "apps file required", mutate: func(s *config.Settings) { s.AppsFile = "" }},
		{name: "admins file required", mutate: func(s *config.Settings) { s.AdminsFile = "" }},
		{name: "blob backend", mutate: func(s *config.Settings) { s.BlobBackend = "disk" }},
		{name: "positive bundle concurrency", mutate: func(s *config.Settings) { s.MaxConcurrentBundles = 0 }},
		{name: "positive rate-limit key cap", mutate: func(s *config.Settings) { s.RateLimitMaxKeys = 0 }},
		{name: "positive rate-limit key cap below one", mutate: func(s *config.Settings) { s.RateLimitMaxKeys = -1 }},
		{name: "production s3 only", mutate: func(s *config.Settings) {
			s.Production = true
			s.BlobBackend = "fs"
			s.PageTokenKeyFile = "page.key"
			s.AdminTLSCertFile = "admin.crt"
			s.AdminTLSKeyFile = "admin.key"
		}},
		{name: "production page key", mutate: func(s *config.Settings) {
			s.Production = true
			s.AdminTLSCertFile = "admin.crt"
			s.AdminTLSKeyFile = "admin.key"
		}},
		{name: "production admin cert", mutate: func(s *config.Settings) {
			s.Production = true
			s.PageTokenKeyFile = "page.key"
			s.AdminTLSKeyFile = "admin.key"
		}},
		{name: "production admin key", mutate: func(s *config.Settings) {
			s.Production = true
			s.PageTokenKeyFile = "page.key"
			s.AdminTLSCertFile = "admin.crt"
		}},
		{name: "production insecure s3", mutate: func(s *config.Settings) {
			s.Production = true
			s.S3Insecure = true
			s.PageTokenKeyFile = "page.key"
			s.AdminTLSCertFile = "admin.crt"
			s.AdminTLSKeyFile = "admin.key"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := valid
			tc.mutate(&settings)
			if err := settings.Validate(); !errors.Is(err, config.ErrInvalidConfig) {
				t.Errorf("Validate() error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

// A rate-limit key cap that is not a positive integer stops start-up
// (lead's spec, R1 T7 review): 0 and -1 are refused by Validate, and a value
// that is not an integer at all is a bind error, which Validate also
// reports as ErrInvalidConfig.
func TestRateLimitMaxKeysRefusesInvalidValues(t *testing.T) {
	for _, value := range []string{"0", "-1", "abc"} {
		t.Run("APPHOST_RATELIMIT_MAX_KEYS="+value, func(t *testing.T) {
			unsetEnv(t, "APPHOST_RATELIMIT_MAX_KEYS")
			t.Setenv("APPHOST_RATELIMIT_MAX_KEYS", value)
			t.Setenv("APPHOST_APPS_FILE", "apps.yaml")
			t.Setenv("APPHOST_ADMINS_FILE", "admins.yaml")
			fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
			settings := config.Bind(fs)
			if err := fs.Parse(nil); err != nil {
				t.Fatal(err)
			}
			if err := settings.Validate(); !errors.Is(err, config.ErrInvalidConfig) {
				t.Errorf("Validate() error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

// bindBooleans binds a lab configuration with the boolean settings controlled
// by the caller: all start unset, the required files are set.
func bindBooleans(t *testing.T, env map[string]string, args []string) (*config.Settings, error) {
	t.Helper()
	unsetEnv(t, "APPHOST_PRODUCTION")
	unsetEnv(t, "APPHOST_ALLOW_SELF_APPROVE")
	unsetEnv(t, "APPHOST_S3_INSECURE")
	t.Setenv("APPHOST_APPS_FILE", "apps.yaml")
	t.Setenv("APPHOST_ADMINS_FILE", "admins.yaml")
	for key, value := range env {
		t.Setenv(key, value)
	}
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	settings := config.Bind(fs)
	return settings, fs.Parse(args)
}

// A boolean setting given a value that is not a boolean stops start-up; it
// never silently becomes true. Unset or empty self-approval means false, the
// safe side. (Q15 ruling: strconv.ParseBool spellings stay accepted.)
func TestAllowSelfApproveRejectsNonBoolean(t *testing.T) {
	for _, key := range []string{"APPHOST_ALLOW_SELF_APPROVE", "APPHOST_PRODUCTION", "APPHOST_S3_INSECURE"} {
		for _, value := range []string{"yes", "on", "maybe"} {
			t.Run(key+"="+value, func(t *testing.T) {
				settings, err := bindBooleans(t, map[string]string{key: value}, nil)
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				if err := settings.Validate(); !errors.Is(err, config.ErrInvalidConfig) {
					t.Errorf("Validate() error = %v, want ErrInvalidConfig", err)
				}
				if settings.AllowSelfApprove || settings.Production || settings.S3Insecure {
					t.Errorf("%s=%q became true", key, value)
				}
			})
		}
	}

	t.Run("flag --allow-self-approve=yes", func(t *testing.T) {
		settings, err := bindBooleans(t, nil, []string{"--allow-self-approve=yes"})
		if err == nil {
			t.Error("--allow-self-approve=yes parsed; start-up must fail")
		}
		if settings.AllowSelfApprove {
			t.Error("--allow-self-approve=yes became true")
		}
	})

	for name, env := range map[string]map[string]string{
		"unset": nil,
		"empty": {"APPHOST_ALLOW_SELF_APPROVE": ""},
	} {
		t.Run(name+" is false", func(t *testing.T) {
			settings, err := bindBooleans(t, env, nil)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if err := settings.Validate(); err != nil {
				t.Errorf("Validate() error = %v, want nil", err)
			}
			if settings.AllowSelfApprove {
				t.Error("self-approval enabled without being asked for")
			}
		})
	}
}
