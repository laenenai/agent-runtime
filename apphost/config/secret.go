package config

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
)

// DSN is a database connection string whose value never appears through Go's
// rendering interfaces. Use Reveal only at the database driver boundary.
type DSN struct {
	v *string
}

// NewDSN wraps raw as a redacting value.
func NewDSN(raw string) DSN {
	return DSN{v: stringPointer(raw)}
}

// Reveal returns the DSN for the database driver, not for logs or errors.
func (d DSN) Reveal() string {
	if d.v == nil {
		return ""
	}
	return *d.v
}

// String implements fmt.Stringer.
func (d DSN) String() string { return "config.DSN(redacted)" }

// Format implements fmt.Formatter.
func (d DSN) Format(state fmt.State, _ rune) { writeRedacted(state, d.String()) }

// MarshalJSON implements json.Marshaler.
func (d DSN) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

// LogValue implements slog.LogValuer.
func (d DSN) LogValue() slog.Value { return slog.StringValue(d.String()) }

// S3Credentials holds static object-store credentials behind redacting
// renderings. The accessors are intended only for the object-store client.
type S3Credentials struct {
	accessKeyID     *string
	secretAccessKey *string
}

// NewS3Credentials wraps the two credential fields as a redacting value.
func NewS3Credentials(accessKeyID, secretAccessKey string) S3Credentials {
	return S3Credentials{
		accessKeyID:     stringPointer(accessKeyID),
		secretAccessKey: stringPointer(secretAccessKey),
	}
}

// AccessKeyID returns the access key for the object-store client.
func (c S3Credentials) AccessKeyID() string {
	if c.accessKeyID == nil {
		return ""
	}
	return *c.accessKeyID
}

// SecretAccessKey returns the secret key for the object-store client.
func (c S3Credentials) SecretAccessKey() string {
	if c.secretAccessKey == nil {
		return ""
	}
	return *c.secretAccessKey
}

// String implements fmt.Stringer.
func (c S3Credentials) String() string { return "config.S3Credentials(redacted)" }

// Format implements fmt.Formatter.
func (c S3Credentials) Format(state fmt.State, _ rune) { writeRedacted(state, c.String()) }

// MarshalJSON implements json.Marshaler.
func (c S3Credentials) MarshalJSON() ([]byte, error) { return json.Marshal(c.String()) }

// LogValue implements slog.LogValuer.
func (c S3Credentials) LogValue() slog.Value { return slog.StringValue(c.String()) }

// String redacts Settings because it transitively holds a DSN.
func (s Settings) String() string { return "config.Settings(redacted)" }

// Format redacts every fmt verb because Settings holds a DSN.
func (s Settings) Format(state fmt.State, _ rune) { writeRedacted(state, s.String()) }

// MarshalJSON redacts Settings rather than serialising connection credentials.
func (s Settings) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// LogValue redacts Settings in structured logs.
func (s Settings) LogValue() slog.Value { return slog.StringValue(s.String()) }

func stringPointer(value string) *string {
	cloned := value
	return &cloned
}

func writeRedacted(state fmt.State, placeholder string) {
	_, _ = io.WriteString(state, placeholder)
}
