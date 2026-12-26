package main

import (
	"bytes"
	"strings"
	"testing"
)

func executeCommand(args ...string) (string, string, error) {
	cmd := newRootCmd()
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return stdout.String(), stderr.String(), err
}

func TestVersionCommand(t *testing.T) {
	oldVersion := version
	version = "1.2.3-test"
	t.Cleanup(func() { version = oldVersion })
	stdout, _, err := executeCommand("version")
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "1.2.3-test\n" {
		t.Errorf("version output = %q, want %q", stdout, "1.2.3-test\n")
	}
}

func TestServeRefusesMissingAppsFile(t *testing.T) {
	const secretPath = "/private/canary-apps-file-path.yaml"
	t.Setenv("APPHOST_APPS_FILE", secretPath)
	t.Setenv("APPHOST_ADMINS_FILE", "/private/second-canary-path.yaml")
	_, _, err := executeCommand("serve", "--dev-lab")
	if err == nil {
		t.Fatal("serve succeeded without a readable apps file, want non-zero exit")
	}
	if !strings.Contains(err.Error(), "APPHOST_APPS_FILE") {
		t.Errorf("error does not name APPHOST_APPS_FILE")
	}
	if strings.Contains(err.Error(), secretPath) {
		t.Errorf("error echoes the apps file path")
	}
}

func TestServeDevLabEnvironment(t *testing.T) {
	t.Setenv("APPHOST_DEV_LAB", "true")
	t.Setenv("APPHOST_APPS_FILE", "/private/missing-apps.yaml")
	t.Setenv("APPHOST_ADMINS_FILE", "/private/missing-admins.yaml")
	_, _, err := executeCommand("serve")
	if err == nil || !strings.Contains(err.Error(), "APPHOST_APPS_FILE") {
		t.Errorf("APPHOST_DEV_LAB=true did not enable the lab serve path: %v", err)
	}
}

func TestServeRefusesProductionBeforeR3(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  bool
		args []string
		want string
	}{
		{name: "dev lab flag is required", args: []string{"serve"}, want: "--dev-lab"},
		{name: "production flag", args: []string{"serve", "--dev-lab", "--production"}, want: "R3"},
		{name: "production environment", env: true, args: []string{"serve", "--dev-lab"}, want: "R3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.env {
				t.Setenv("APPHOST_PRODUCTION", "true")
			}
			t.Setenv("APPHOST_APPS_FILE", "/private/production-canary-apps.yaml")
			t.Setenv("APPHOST_ADMINS_FILE", "/private/production-canary-admins.yaml")
			_, _, err := executeCommand(tc.args...)
			if err == nil {
				t.Fatal("serve accepted production before R3")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to name %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "production-canary") {
				t.Errorf("error echoes a configured path")
			}
		})
	}
}
