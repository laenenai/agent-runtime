// Package config parses and validates apphost's YAML and process settings.
// Configuration errors identify fields without echoing values.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/spf13/pflag"
)

// ErrInvalidConfig identifies every configuration refusal. Callers must use
// errors.Is rather than matching error strings.
var ErrInvalidConfig = errors.New("apphost/config: invalid configuration")

// Settings contains process-level apphost settings. Its rendering methods,
// implemented in secret.go, redact the DatabaseURL it carries.
type Settings struct {
	AppsFile, AdminsFile              string
	DatabaseURL                       DSN
	Listen, AdminListen               string
	HealthListen                      string
	AdminTLSCertFile, AdminTLSKeyFile string
	BlobBackend                       string
	BlobDir                           string
	S3Endpoint, S3Bucket, S3Region    string
	S3CredentialsFile                 string
	S3Insecure                        bool
	PageTokenKeyFile                  string
	MaxConcurrentBundles              int
	RateLimitMaxKeys                  int
	Production                        bool
	AllowSelfApprove                  bool
	LogLevel                          string

	bindErr error
}

// Bind registers apphost's exact 21 settings flags. Each flag's default comes
// from its APPHOST_* environment variable, falling back to the built-in value.
func Bind(flags *pflag.FlagSet) *Settings {
	settings := &Settings{}
	settings.AppsFile = envOrDefault("APPHOST_APPS_FILE", "")
	settings.AdminsFile = envOrDefault("APPHOST_ADMINS_FILE", "")
	flags.StringVar(&settings.AppsFile, "apps-file", settings.AppsFile, "apps YAML file")
	flags.StringVar(&settings.AdminsFile, "admins-file", settings.AdminsFile, "admins YAML file")

	dsn := NewDSN(envOrDefault("APPHOST_DATABASE_URL", ""))
	settings.DatabaseURL = dsn
	flags.Var(dsnFlag{target: &settings.DatabaseURL}, "database-url", "Postgres DSN")

	settings.Listen = envOrDefault("APPHOST_LISTEN", ":8443")
	settings.AdminListen = envOrDefault("APPHOST_ADMIN_LISTEN", "127.0.0.1:9443")
	settings.HealthListen = envOrDefault("APPHOST_HEALTH_LISTEN", "127.0.0.1:9090")
	flags.StringVar(&settings.Listen, "listen", settings.Listen, "app listen address")
	flags.StringVar(&settings.AdminListen, "admin-listen", settings.AdminListen, "admin listen address")
	flags.StringVar(&settings.HealthListen, "health-listen", settings.HealthListen, "health listen address (loopback by default)")

	settings.AdminTLSCertFile = envOrDefault("APPHOST_ADMIN_TLS_CERT_FILE", "")
	settings.AdminTLSKeyFile = envOrDefault("APPHOST_ADMIN_TLS_KEY_FILE", "")
	flags.StringVar(&settings.AdminTLSCertFile, "admin-tls-cert-file", settings.AdminTLSCertFile, "admin TLS certificate file")
	flags.StringVar(&settings.AdminTLSKeyFile, "admin-tls-key-file", settings.AdminTLSKeyFile, "admin TLS key file")

	settings.BlobBackend = envOrDefault("APPHOST_BLOB_BACKEND", "s3")
	settings.BlobDir = envOrDefault("APPHOST_BLOB_DIR", "")
	settings.S3Endpoint = envOrDefault("APPHOST_S3_ENDPOINT", "")
	settings.S3Bucket = envOrDefault("APPHOST_S3_BUCKET", "")
	settings.S3Region = envOrDefault("APPHOST_S3_REGION", "")
	settings.S3CredentialsFile = envOrDefault("APPHOST_S3_CREDENTIALS_FILE", "")
	settings.S3Insecure = false
	if raw, ok := os.LookupEnv("APPHOST_S3_INSECURE"); ok {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			settings.rememberBindError("APPHOST_S3_INSECURE must be a boolean")
		} else {
			settings.S3Insecure = parsed
		}
	}
	settings.PageTokenKeyFile = envOrDefault("APPHOST_PAGE_TOKEN_KEY_FILE", "")
	flags.StringVar(&settings.BlobBackend, "blob-backend", settings.BlobBackend, "blob backend: s3 or fs")
	flags.StringVar(&settings.BlobDir, "blob-dir", settings.BlobDir, "filesystem blob directory")
	flags.StringVar(&settings.S3Endpoint, "s3-endpoint", settings.S3Endpoint, "S3 endpoint")
	flags.StringVar(&settings.S3Bucket, "s3-bucket", settings.S3Bucket, "S3 bucket")
	flags.StringVar(&settings.S3Region, "s3-region", settings.S3Region, "S3 region")
	flags.StringVar(&settings.S3CredentialsFile, "s3-credentials-file", settings.S3CredentialsFile, "S3 credentials JSON file")
	flags.BoolVar(&settings.S3Insecure, "s3-insecure", settings.S3Insecure, "allow plaintext S3 outside production")
	flags.StringVar(&settings.PageTokenKeyFile, "page-token-key-file", settings.PageTokenKeyFile, "32-byte page-token key file")

	settings.MaxConcurrentBundles = 8
	if raw, ok := os.LookupEnv("APPHOST_MAX_CONCURRENT_BUNDLES"); ok {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			settings.rememberBindError("APPHOST_MAX_CONCURRENT_BUNDLES must be an integer")
		} else {
			settings.MaxConcurrentBundles = parsed
		}
	}
	flags.IntVar(&settings.MaxConcurrentBundles, "max-concurrent-bundles", settings.MaxConcurrentBundles, "maximum concurrent bundle responses")

	settings.RateLimitMaxKeys = 100000
	if raw, ok := os.LookupEnv("APPHOST_RATELIMIT_MAX_KEYS"); ok {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			settings.rememberBindError("APPHOST_RATELIMIT_MAX_KEYS must be an integer")
		} else {
			settings.RateLimitMaxKeys = parsed
		}
	}
	flags.IntVar(&settings.RateLimitMaxKeys, "ratelimit-max-keys", settings.RateLimitMaxKeys, "maximum live rate-limit buckets before the limiter fails closed")

	settings.Production = false
	if raw, ok := os.LookupEnv("APPHOST_PRODUCTION"); ok {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			settings.rememberBindError("APPHOST_PRODUCTION must be a boolean")
		} else {
			settings.Production = parsed
		}
	}
	flags.BoolVar(&settings.Production, "production", settings.Production, "enable production validation")

	settings.AllowSelfApprove = false
	if raw, ok := os.LookupEnv("APPHOST_ALLOW_SELF_APPROVE"); ok && raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			settings.rememberBindError("APPHOST_ALLOW_SELF_APPROVE must be a boolean")
		} else {
			settings.AllowSelfApprove = parsed
		}
	}
	flags.BoolVar(&settings.AllowSelfApprove, "allow-self-approve", settings.AllowSelfApprove, "allow a publisher to approve their own version")

	settings.LogLevel = envOrDefault("APPHOST_LOG_LEVEL", "info")
	flags.StringVar(&settings.LogLevel, "log-level", settings.LogLevel, "log level")
	return settings
}

// Validate applies process-level validation. Production additionally requires
// S3, a page-token key and both admin TLS files.
func (s *Settings) Validate() error {
	if s.bindErr != nil {
		return s.bindErr
	}
	if s.AppsFile == "" {
		return invalidField("APPHOST_APPS_FILE", "is required")
	}
	if s.AdminsFile == "" {
		return invalidField("APPHOST_ADMINS_FILE", "is required")
	}
	if s.MaxConcurrentBundles <= 0 {
		return invalidField("max_concurrent_bundles", "must be positive")
	}
	if s.RateLimitMaxKeys < 1 {
		return invalidField("ratelimit_max_keys", "must be positive")
	}
	if s.BlobBackend != "s3" && s.BlobBackend != "fs" {
		return invalidField("blob_backend", "must be s3 or fs")
	}
	if !s.Production {
		return nil
	}
	if s.BlobBackend != "s3" {
		return invalidField("blob_backend", "must be s3 in production")
	}
	if s.S3Insecure {
		return invalidField("s3_insecure", "must be false in production")
	}
	if s.PageTokenKeyFile == "" {
		return invalidField("page_token_key_file", "is required in production")
	}
	if s.AdminTLSCertFile == "" {
		return invalidField("admin_tls_cert_file", "is required in production")
	}
	if s.AdminTLSKeyFile == "" {
		return invalidField("admin_tls_key_file", "is required in production")
	}
	return nil
}

func (s *Settings) rememberBindError(message string) {
	if s.bindErr == nil {
		s.bindErr = fmt.Errorf("%w: %s", ErrInvalidConfig, message)
	}
}

func envOrDefault(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

func invalidField(field, reason string) error {
	return fmt.Errorf("%w: %s %s", ErrInvalidConfig, field, reason)
}

type dsnFlag struct {
	target *DSN
}

func (f dsnFlag) String() string {
	if f.target == nil {
		return NewDSN("").String()
	}
	return f.target.String()
}

func (f dsnFlag) Set(raw string) error {
	*f.target = NewDSN(raw)
	return nil
}

func (f dsnFlag) Type() string { return "string" }
