package config_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/config"
)

func adminBlock(name, pin, app, roles string) string {
	return fmt.Sprintf(`  - name: %s
    client_cert_sha256: %q
    grants: {%s: [%s]}
`, name, pin, app, roles)
}

func TestLoadAdmins(t *testing.T) {
	apps, err := config.LoadApps(oneAppYAML(), false)
	if err != nil {
		t.Fatal(err)
	}
	pin := strings.Repeat("AB:CD", 16)
	admins, err := config.LoadAdmins([]byte("admins:\n"+adminBlock("alice", pin, "hdm", "publish, approve, stop, keys")), apps)
	if err != nil {
		t.Fatal(err)
	}
	if len(admins) != 1 {
		t.Fatalf("len(admins) = %d, want 1", len(admins))
	}
	if got, want := admins[0].ClientCertSHA256, strings.Repeat("abcd", 16); got != want {
		t.Errorf("normalised pin = %q, want %q", got, want)
	}
	if len(admins[0].Grants["hdm"]) != 4 {
		t.Errorf("grants = %#v", admins[0].Grants)
	}
}

func TestLoadAdminsRefuses(t *testing.T) {
	apps, err := config.LoadApps(oneAppYAML(), false)
	if err != nil {
		t.Fatal(err)
	}
	pin := strings.Repeat("AB:CD", 16)
	otherPin := strings.Repeat("12:34", 16)
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{name: "duplicate pin after normalisation", raw: []byte("admins:\n" +
			adminBlock("alice", pin, "hdm", "publish") +
			adminBlock("bob", strings.Repeat("abcd", 16), "hdm", "stop"))},
		{name: "pin not 64 hex", raw: []byte("admins:\n" + adminBlock("alice", "abc", "hdm", "publish"))},
		{name: "unknown role", raw: []byte("admins:\n" + adminBlock("alice", pin, "hdm", "destroy"))},
		{name: "unknown app", raw: []byte("admins:\n" + adminBlock("alice", pin, "ghost", "publish"))},
		{name: "duplicate admin name", raw: []byte("admins:\n" +
			adminBlock("alice", pin, "hdm", "publish") +
			adminBlock("alice", otherPin, "hdm", "stop"))},
		{name: "admin with no grants", raw: []byte("admins:\n" + adminBlock("alice", pin, "hdm", ""))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.LoadAdmins(tc.raw, apps)
			if !errors.Is(err, config.ErrInvalidConfig) {
				t.Errorf("LoadAdmins() error = %v, want errors.Is(err, ErrInvalidConfig)", err)
			}
		})
	}
}
