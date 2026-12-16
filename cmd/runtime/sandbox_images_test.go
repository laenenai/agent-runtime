package main

import (
	"strings"
	"testing"
)

// TestSandboxImagesEnvMustContainDefault proves the image allowlist defaults to
// the deployment image and refuses a list that omits it or names something
// that cannot be a sandbox image.
func TestSandboxImagesEnvMustContainDefault(t *testing.T) {
	t.Parallel()

	t.Run("unset uses the deployment image", func(t *testing.T) {
		got, err := parseSandboxImages("", "base")
		if err != nil {
			t.Fatalf("parseSandboxImages: %v", err)
		}
		if len(got) != 1 || got[0] != "base" {
			t.Errorf("images = %v, want [base]", got)
		}
	})

	t.Run("list is kept in order", func(t *testing.T) {
		got, err := parseSandboxImages(" base, docs ,base", "base")
		if err != nil {
			t.Fatalf("parseSandboxImages: %v", err)
		}
		if len(got) != 2 || got[0] != "base" || got[1] != "docs" {
			t.Errorf("images = %v, want [base docs]", got)
		}
	})

	t.Run("a list without the default is refused", func(t *testing.T) {
		_, err := parseSandboxImages("docs", "base")
		if err == nil {
			t.Fatal("parseSandboxImages accepted a list without the deployment image")
		}
		if !strings.Contains(err.Error(), "SANDBOX_IMAGE") {
			t.Errorf("error = %v, want it to name SANDBOX_IMAGE", err)
		}
	})

	t.Run("an invalid image name is refused", func(t *testing.T) {
		if _, err := parseSandboxImages("base,../docs", "base"); err == nil {
			t.Fatal("parseSandboxImages accepted an invalid image name")
		}
	})
}
