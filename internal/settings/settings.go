// Package settings is the registry of a command's operator settings. Every
// setting is a flag that reads its existing environment variable when the flag
// is not given (flag > env > default), and Usage renders the flags grouped with
// their variables. The standard OTEL_* variables stay environment-only because
// the OpenTelemetry SDK reads them directly; Usage lists them under
// "Environment".
package settings

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/pflag"
)

// Kind is the value type of a setting's flag.
type Kind int

// The supported setting kinds.
const (
	KindString Kind = iota
	KindBool
	KindInt
	KindInt64
	KindDuration
	KindStringSlice
)

// Setting describes one operator setting. Name is the flag name without leading
// dashes. Env is the variable read when the flag is not given; it is empty for
// a flag-only setting. Default is used when neither flag nor variable is set.
// Help is the flag description and Kind selects the typed getter.
type Setting struct {
	Name    string
	Env     string
	Default string
	Help    string
	Kind    Kind
}

// EnvironmentVar is an environment-only variable listed under "Environment" in
// usage output. These are read by the OpenTelemetry SDK rather than through the
// settings registry.
type EnvironmentVar struct {
	Name string
	Help string
}

var environmentVars = []EnvironmentVar{
	{Name: "OTEL_EXPORTER_OTLP_ENDPOINT", Help: "OTLP collector endpoint for traces and metrics"},
	{Name: "OTEL_EXPORTER_OTLP_HEADERS", Help: "OTLP exporter request headers"},
	{Name: "OTEL_EXPORTER_OTLP_TIMEOUT", Help: "OTLP exporter timeout in milliseconds"},
	{Name: "OTEL_EXPORTER_OTLP_CERTIFICATE", Help: "path to the CA certificate for the OTLP endpoint"},
	{Name: "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE", Help: "path to the client certificate for the OTLP endpoint"},
	{Name: "OTEL_EXPORTER_OTLP_CLIENT_KEY", Help: "path to the client private key for the OTLP endpoint"},
	{Name: "OTEL_TRACES_EXPORTER", Help: "trace exporter selection (otlp or none)"},
	{Name: "OTEL_METRICS_EXPORTER", Help: "metric exporter selection (otlp or none)"},
	{Name: "OTEL_LOGS_EXPORTER", Help: "log exporter selection (otlp or none)"},
	{Name: "OTEL_TRACES_SAMPLER", Help: "trace sampler selection (parentbased_traceidratio or always_off)"},
	{Name: "OTEL_TRACES_SAMPLER_ARG", Help: "trace sampler ratio between 0 and 1"},
	{Name: "OTEL_SERVICE_NAME", Help: "service name resource attribute (each component sets its own)"},
	{Name: "OTEL_RESOURCE_ATTRIBUTES", Help: "additional resource attributes"},
}

func validateSetting(s Setting) error {
	if s.Name == "" || strings.HasPrefix(s.Name, "-") || strings.ContainsAny(s.Name, " \t\r\n") {
		return fmt.Errorf("settings: invalid flag name %q", s.Name)
	}
	if strings.HasPrefix(s.Env, "OTEL_") {
		return fmt.Errorf("settings: %s is environment-only", s.Env)
	}
	return nil
}

// Bind registers a flag on fs for every setting. A setting with an environment
// variable takes that variable's value as the flag default when the variable is
// set; a flag given on the command line overrides it. Components may share
// settings, so a flag already registered with the same environment is left
// alone.
func Bind(fs *pflag.FlagSet, ss []Setting) error {
	for _, s := range ss {
		if err := validateSetting(s); err != nil {
			return err
		}
		if existing := fs.Lookup(s.Name); existing != nil {
			if s.Env == "" || strings.Contains(existing.Usage, "[$"+s.Env+"]") {
				continue
			}
			return fmt.Errorf("settings: flag %q already registered with a different environment", s.Name)
		}
		def := s.Default
		if s.Env != "" {
			if v := os.Getenv(s.Env); v != "" {
				def = v
			}
		}
		usage := s.Help
		if s.Env != "" {
			usage += " [$" + s.Env + "]"
		}
		if err := registerFlag(fs, s, def, usage); err != nil {
			return err
		}
	}
	return nil
}

func registerFlag(fs *pflag.FlagSet, s Setting, def, usage string) error {
	switch s.Kind {
	case KindString:
		fs.String(s.Name, def, usage)
	case KindBool:
		v, err := strconv.ParseBool(strings.TrimSpace(def))
		if err != nil {
			return fmt.Errorf("settings: %s default %q: %w", s.Name, def, err)
		}
		fs.Bool(s.Name, v, usage)
	case KindInt:
		v, err := strconv.Atoi(strings.TrimSpace(def))
		if err != nil {
			return fmt.Errorf("settings: %s default %q: %w", s.Name, def, err)
		}
		fs.Int(s.Name, v, usage)
	case KindInt64:
		v, err := strconv.ParseInt(strings.TrimSpace(def), 10, 64)
		if err != nil {
			return fmt.Errorf("settings: %s default %q: %w", s.Name, def, err)
		}
		fs.Int64(s.Name, v, usage)
	case KindDuration:
		v, err := time.ParseDuration(strings.TrimSpace(def))
		if err != nil {
			return fmt.Errorf("settings: %s default %q: %w", s.Name, def, err)
		}
		fs.Duration(s.Name, v, usage)
	case KindStringSlice:
		fs.StringSlice(s.Name, splitList(def), usage)
	default:
		return fmt.Errorf("settings: unknown kind %d for %s", s.Kind, s.Name)
	}
	return nil
}

func splitList(raw string) []string {
	if raw == "" {
		return nil
	}
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// String returns the value of the named string flag.
func String(fs *pflag.FlagSet, name string) string {
	v, err := fs.GetString(name)
	if err != nil {
		return ""
	}
	return v
}

// Bool returns the value of the named boolean flag.
func Bool(fs *pflag.FlagSet, name string) bool {
	v, err := fs.GetBool(name)
	if err != nil {
		return false
	}
	return v
}

// Int returns the value of the named int flag.
func Int(fs *pflag.FlagSet, name string) int {
	v, err := fs.GetInt(name)
	if err != nil {
		return 0
	}
	return v
}

// Int64 returns the value of the named int64 flag.
func Int64(fs *pflag.FlagSet, name string) int64 {
	v, err := fs.GetInt64(name)
	if err != nil {
		return 0
	}
	return v
}

// Duration returns the value of the named duration flag.
func Duration(fs *pflag.FlagSet, name string) time.Duration {
	v, err := fs.GetDuration(name)
	if err != nil {
		return 0
	}
	return v
}

// StringSlice returns the value of the named comma-separated string flag.
func StringSlice(fs *pflag.FlagSet, name string) []string {
	v, err := fs.GetStringSlice(name)
	if err != nil {
		return nil
	}
	return v
}

// Usage renders the registered flags under "Flags" with each setting's
// environment variable in [$ENV], followed by the standard environment-only
// OTEL_* variables under "Environment".
func Usage(fs *pflag.FlagSet, ss []Setting) string {
	var b strings.Builder
	b.WriteString("Flags:\n")
	for _, s := range ss {
		f := fs.Lookup(s.Name)
		if f == nil {
			continue
		}
		b.WriteString("  --")
		b.WriteString(s.Name)
		if typ := f.Value.Type(); typ != "bool" {
			b.WriteByte(' ')
			b.WriteString(typ)
		}
		b.WriteString("   ")
		b.WriteString(s.Help)
		if s.Env != "" {
			b.WriteString(" [$")
			b.WriteString(s.Env)
			b.WriteByte(']')
		}
		b.WriteString(" (default ")
		b.WriteString(strconv.Quote(f.DefValue))
		b.WriteString(")\n")
	}
	b.WriteString("\nEnvironment:\n")
	for _, e := range environmentVars {
		b.WriteString("  ")
		b.WriteString(e.Name)
		b.WriteString("   ")
		b.WriteString(e.Help)
		b.WriteByte('\n')
	}
	return b.String()
}
