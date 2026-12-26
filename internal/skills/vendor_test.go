package skills_test

import (
	"context"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"unicode/utf8"

	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/sdk/go/core/skillhash"
)

// vendorDir holds third-party skills adopted into the repo (see its README).
const vendorDir = "../../skills/vendor/anthropic"

// runtimeInstall matches a command that installs packages at run time. The
// sandbox has no network, so a skill that tells the model to install
// something cannot work; its packages are baked into the sandbox image.
var runtimeInstall = regexp.MustCompile(`\b(npm|pnpm|pip3?)\s+install\b|\bpnpm\s+add\b|\bpython3?\s+-m\s+pip\s+install\b`)

// vendorMaxSteps is the step budget each vendored skill declares: the ones
// that build a file and check it need more than the default 25 steps. A skill
// missing here declares none.
var vendorMaxSteps = map[string]string{
	"docx":                  "60",
	"pptx":                  "60",
	"xlsx":                  "60",
	"web-artifacts-builder": "60",
	"pdf":                   "40",
}

// TestVendoredSkillsParse proves every vendored skill is one the runtime
// loads and runs: it parses, names the tools it may use and the sandbox image
// it needs, fits in a skill bundle, and installs nothing at run time.
func TestVendoredSkillsParse(t *testing.T) {
	t.Parallel()

	entries, err := os.ReadDir(vendorDir)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		found++
		name := entry.Name()
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join(vendorDir, name)
			document, err := os.ReadFile(filepath.Join(dir, "SKILL.md")) // #nosec G304 -- a fixed directory in the repo.
			if err != nil {
				t.Fatal(err)
			}
			skill, err := skills.Parse(name, document)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if len(skill.AllowedTools) == 0 {
				t.Error("allowed-tools is empty")
			}
			if skill.Metadata["x-runtime.sandbox.image"] == "" {
				t.Error("metadata x-runtime.sandbox.image is missing")
			}
			if got := skill.Metadata["x-runtime.max-steps"]; got != vendorMaxSteps[name] {
				t.Errorf("metadata x-runtime.max-steps = %q, want %q", got, vendorMaxSteps[name])
			}
			if _, err := os.Stat(filepath.Join(dir, "LICENSE.txt")); err != nil {
				t.Errorf("LICENSE.txt: %v", err)
			}

			// The bundle goes through the real source, which refuses one
			// above the limit with ErrBundleTooLarge and checks the hash.
			fsys := os.DirFS(dir)
			hashed, err := skillhash.FromDir(fsys)
			if err != nil {
				t.Fatalf("FromDir: %v", err)
			}
			bundle := filepath.Join(t.TempDir(), name+".tar.gz")
			file, err := os.Create(bundle) // #nosec G304 -- a test temp dir.
			if err != nil {
				t.Fatal(err)
			}
			writeErr := skills.WriteBundle(file, fsys)
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			if writeErr != nil {
				t.Fatalf("WriteBundle: %v", writeErr)
			}
			cache, err := skills.NewCache(t.TempDir(), 64<<20)
			if err != nil {
				t.Fatal(err)
			}
			source := skills.NewSignedURLSource(skills.SourceConfig{AllowedHosts: []string{"file"}, Cache: cache})
			ref := authn.SkillRef{Name: name, Hash: hashed.Hash, URL: (&url.URL{Scheme: "file", Path: bundle}).String()}
			if _, err := source.Fetch(context.Background(), testTenant, ref); err != nil {
				if errors.Is(err, skills.ErrBundleTooLarge) {
					t.Fatalf("bundle exceeds the size limit: %v", err)
				}
				t.Fatalf("Fetch: %v", err)
			}

			err = fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				data, err := fs.ReadFile(fsys, path)
				if err != nil {
					return err
				}
				if !utf8.Valid(data) {
					return nil // binary: an archive, an image or a PDF
				}
				for _, match := range runtimeInstall.FindAll(data, -1) {
					t.Errorf("%s: runtime package install %q", path, match)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
	if found == 0 {
		t.Fatalf("no skills under %s", vendorDir)
	}
}
