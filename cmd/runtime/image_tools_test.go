package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLoadImageTools proves the runtime reads each allowed image's tools.md,
// refuses one over the size cap, skips a missing one, and does nothing when
// SANDBOX_TOOLS_DIR is unset.
func TestLoadImageTools(t *testing.T) {
	t.Parallel()

	write := func(t *testing.T, dir, image, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, image), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, image, "tools.md"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("reads allowed images", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		write(t, dir, "base", "BASE TOOLS\n")
		write(t, dir, "docs", "DOCS TOOLS\n")
		write(t, dir, "other", "NOT ALLOWED\n")
		got, err := loadImageTools(dir, []string{"base", "docs"})
		if err != nil {
			t.Fatalf("loadImageTools: %v", err)
		}
		if len(got) != 2 || got["base"] != "BASE TOOLS" || got["docs"] != "DOCS TOOLS" {
			t.Errorf("loadImageTools = %q, want base and docs only", got)
		}
	})

	t.Run("oversize is an error", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		write(t, dir, "base", strings.Repeat("x", maxImageToolsBytes+1))
		if _, err := loadImageTools(dir, []string{"base"}); err == nil {
			t.Fatal("loadImageTools accepted a description over the size cap")
		}
	})

	t.Run("exactly the cap is accepted", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		write(t, dir, "base", strings.Repeat("x", maxImageToolsBytes))
		got, err := loadImageTools(dir, []string{"base"})
		if err != nil {
			t.Fatalf("loadImageTools: %v", err)
		}
		if len(got["base"]) != maxImageToolsBytes {
			t.Errorf("description length = %d, want %d", len(got["base"]), maxImageToolsBytes)
		}
	})

	t.Run("missing file has no entry", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		write(t, dir, "base", "BASE TOOLS")
		got, err := loadImageTools(dir, []string{"base", "docs"})
		if err != nil {
			t.Fatalf("loadImageTools: %v", err)
		}
		if _, ok := got["docs"]; ok || got["base"] != "BASE TOOLS" {
			t.Errorf("loadImageTools = %q, want only base", got)
		}
	})

	t.Run("unset dir is empty", func(t *testing.T) {
		t.Parallel()
		got, err := loadImageTools("", []string{"base", "docs"})
		if err != nil {
			t.Fatalf("loadImageTools: %v", err)
		}
		if len(got) != 0 {
			t.Errorf("loadImageTools = %q, want empty", got)
		}
	})
}
