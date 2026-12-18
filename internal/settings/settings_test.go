package settings_test

import (
	"bufio"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/spf13/pflag"

	"github.com/laenenai/agent-runtime/internal/settings"
)

func TestEnvOverridesDefaultFlagOverridesEnv(t *testing.T) {
	const (
		flagName = "greeting"
		envName  = "SETTINGS_TEST_GREETING"
	)
	ss := []settings.Setting{{
		Name:    flagName,
		Env:     envName,
		Default: "default",
		Help:    "greeting to use",
		Kind:    settings.KindString,
	}}

	cases := []struct {
		name string
		env  string
		args []string
		want string
	}{
		{name: "default", env: "", args: nil, want: "default"},
		{name: "env overrides default", env: "from-env", args: nil, want: "from-env"},
		{name: "flag overrides env", env: "from-env", args: []string{"--greeting", "from-flag"}, want: "from-flag"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(envName, tc.env)
			fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
			if err := settings.Bind(fs, ss); err != nil {
				t.Fatalf("Bind: %v", err)
			}
			if err := fs.Parse(tc.args); err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if got := settings.String(fs, flagName); got != tc.want {
				t.Errorf("String(%q) = %q, want %q", flagName, got, tc.want)
			}
		})
	}
}

func TestTypedGetters(t *testing.T) {
	t.Setenv("SETTINGS_TEST_BOOL", "true")
	t.Setenv("SETTINGS_TEST_INT", "7")
	t.Setenv("SETTINGS_TEST_INT64", "9000000000")
	t.Setenv("SETTINGS_TEST_DURATION", "1500ms")
	t.Setenv("SETTINGS_TEST_LIST", "a, b")

	ss := []settings.Setting{
		{Name: "flag-bool", Env: "SETTINGS_TEST_BOOL", Default: "false", Kind: settings.KindBool},
		{Name: "flag-int", Env: "SETTINGS_TEST_INT", Default: "1", Kind: settings.KindInt},
		{Name: "flag-int64", Env: "SETTINGS_TEST_INT64", Default: "1", Kind: settings.KindInt64},
		{Name: "flag-duration", Env: "SETTINGS_TEST_DURATION", Default: "1s", Kind: settings.KindDuration},
		{Name: "flag-list", Env: "SETTINGS_TEST_LIST", Default: "x", Kind: settings.KindStringSlice},
	}
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	if err := settings.Bind(fs, ss); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if err := fs.Parse([]string{"--flag-bool=false", "--flag-int=9", "--flag-duration=2m"}); err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if got := settings.Bool(fs, "flag-bool"); got {
		t.Errorf("Bool = %v, want false", got)
	}
	if got := settings.Int(fs, "flag-int"); got != 9 {
		t.Errorf("Int = %d, want 9", got)
	}
	if got := settings.Int64(fs, "flag-int64"); got != 9000000000 {
		t.Errorf("Int64 = %d, want 9000000000", got)
	}
	if got := settings.Duration(fs, "flag-duration"); got != 2*time.Minute {
		t.Errorf("Duration = %s, want 2m", got)
	}
	if got := settings.StringSlice(fs, "flag-list"); strings.Join(got, ",") != "a,b" {
		t.Errorf("StringSlice = %v, want [a b]", got)
	}
}

func snapshotNames(t *testing.T) []string {
	t.Helper()
	f, err := os.Open("testdata/env-today.txt")
	if err != nil {
		t.Fatalf("open snapshot: %v", err)
	}
	defer func() { _ = f.Close() }()
	var names []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		name := strings.TrimSpace(sc.Text())
		if name != "" {
			names = append(names, name)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	if len(names) != 51 {
		t.Fatalf("snapshot has %d names, want 51", len(names))
	}
	return names
}

func settingsForSnapshot(names []string) []settings.Setting {
	ss := make([]settings.Setting, 0, len(names))
	for _, name := range names {
		if strings.HasPrefix(name, "OTEL_") {
			continue
		}
		ss = append(ss, settings.Setting{
			Name:    strings.ToLower(strings.ReplaceAll(name, "_", "-")),
			Env:     name,
			Default: "x",
			Help:    "setting " + name,
			Kind:    settings.KindString,
		})
	}
	return ss
}

func TestEveryEnvVarHasAFlag(t *testing.T) {
	names := snapshotNames(t)
	ss := settingsForSnapshot(names)
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	if err := settings.Bind(fs, ss); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	for _, s := range ss {
		f := fs.Lookup(s.Name)
		if f == nil {
			t.Errorf("env %s has no flag --%s", s.Env, s.Name)
			continue
		}
		if !strings.Contains(f.Usage, "[$"+s.Env+"]") {
			t.Errorf("flag --%s usage %q does not name %s", s.Name, f.Usage, s.Env)
		}
	}
}

func TestHelpListsEveryVariable(t *testing.T) {
	names := snapshotNames(t)
	ss := settingsForSnapshot(names)
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	if err := settings.Bind(fs, ss); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	usage := settings.Usage(fs, ss)
	if !strings.Contains(usage, "Flags:") {
		t.Fatalf("usage has no Flags group:\n%s", usage)
	}
	envAt := strings.Index(usage, "Environment:")
	if envAt < 0 {
		t.Fatalf("usage has no Environment group:\n%s", usage)
	}
	flagsPart, envPart := usage[:envAt], usage[envAt:]
	for _, name := range names {
		if strings.HasPrefix(name, "OTEL_") {
			if !strings.Contains(envPart, name) {
				t.Errorf("Environment group does not list %s:\n%s", name, envPart)
			}
			continue
		}
		if !strings.Contains(flagsPart, "[$"+name+"]") {
			t.Errorf("Flags group does not name %s:\n%s", name, flagsPart)
		}
		if !strings.Contains(flagsPart, "(default ") {
			t.Errorf("Flags group does not show defaults:\n%s", flagsPart)
		}
	}
}
