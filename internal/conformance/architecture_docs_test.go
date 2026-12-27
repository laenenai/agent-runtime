package conformance_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The three architecture pages are documentation, but they drift exactly the
// way code does: binaries are added, ADRs are written, links rot, and an env
// var is renamed. The tests below pin them to the repository: every binary
// under cmd/, every ADR, every relative link and every env var named in a
// "Run modes" table must exist. They read files only; nothing here needs
// Docker, KVM, root or a network.

var archFiles = []string{
	"docs/architecture/overview.md",
	"docs/architecture/map.html",
	"docs/architecture/authz.html",
}

// archRead reads one architecture file relative to the repository root.
func archRead(t *testing.T, rel string) string {
	t.Helper()
	// #nosec G304 -- rel is one of this test's own architecture files, never input.
	data, err := os.ReadFile(filepath.Join(repoRoot, rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(data)
}

// archNamesCmdDir reports whether the page names cmd/<name> as a whole
// word. A plain substring check is not enough: cmd/sandboxd-lab must not
// satisfy the check for cmd/sandboxd, so a mention counts only when the
// byte after it cannot continue a directory name.
func archNamesCmdDir(page, name string) bool {
	needle := "cmd/" + name
	for i := 0; ; {
		j := strings.Index(page[i:], needle)
		if j < 0 {
			return false
		}
		i += j + len(needle)
		if i >= len(page) || !isNameByte(page[i]) {
			return true
		}
	}
}

// isNameByte reports whether c can continue a directory name.
func isNameByte(c byte) bool {
	return c == '-' || c == '_' ||
		(c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// TestArchitectureDocsCoverRepo pins the three architecture pages to the
// repository: every binary under cmd/ is named in map.html, every ADR is
// linked from it, every relative link in the three files resolves, and every
// env var named in a "Run modes" table exists. It reads files only; nothing
// here needs Docker, KVM, root or a network.
func TestArchitectureDocsCoverRepo(t *testing.T) {
	t.Run("cmd directories named", func(t *testing.T) {
		entries, err := os.ReadDir(filepath.Join(repoRoot, "cmd"))
		if err != nil {
			t.Fatalf("read cmd: %v", err)
		}
		if len(entries) == 0 {
			t.Fatal("cmd has no entries: the worktree is incomplete")
		}
		m := archRead(t, "docs/architecture/map.html")
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			if name := e.Name(); !archNamesCmdDir(m, name) {
				t.Errorf("docs/architecture/map.html does not name cmd/%s", name)
			}
		}
	})

	t.Run("ADRs linked", func(t *testing.T) {
		entries, err := os.ReadDir(filepath.Join(repoRoot, "docs", "adr"))
		if err != nil {
			t.Fatalf("read docs/adr: %v", err)
		}
		m := archRead(t, "docs/architecture/map.html")
		linked := 0
		for _, e := range entries {
			name := e.Name()
			if !strings.HasSuffix(name, ".md") || name == "README.md" {
				continue
			}
			// The pages live in docs/architecture, so a link to an ADR is
			// the relative path ../adr/<file>.
			if !strings.Contains(m, "../adr/"+name) {
				t.Errorf("docs/architecture/map.html does not link docs/adr/%s", name)
			}
			linked++
		}
		if linked == 0 {
			t.Fatal("docs/adr contains no ADR files: the worktree is incomplete")
		}
		if !strings.Contains(m, "../adr/README.md") {
			t.Error("docs/architecture/map.html does not link the ADR index (docs/adr/README.md)")
		}
	})

	t.Run("relative links resolve", func(t *testing.T) {
		base := filepath.Join(repoRoot, "docs", "architecture")
		for _, rel := range archFiles {
			text := archRead(t, rel)
			var targets []string
			for _, re := range []*regexp.Regexp{mdLinkRE, hrefRE, jsPathRE} {
				for _, match := range re.FindAllStringSubmatch(text, -1) {
					targets = append(targets, match[1])
				}
			}
			if strings.HasSuffix(rel, ".html") && len(targets) == 0 {
				t.Errorf("%s contains no links at all", rel)
			}
			for _, target := range targets {
				if schemeRE.MatchString(target) {
					continue
				}
				if strings.Contains(target, "$") {
					continue // a JavaScript template literal (href="${CT}"), not a file
				}
				path := filepath.Join(base, filepath.FromSlash(target))
				if _, err := os.Stat(path); err != nil {
					t.Errorf("%s links %q, which does not exist", rel, target)
				}
			}
		}
	})

	t.Run("run modes env vars exist", func(t *testing.T) {
		envToday := make(map[string]bool)
		raw, err := os.ReadFile(filepath.Join(repoRoot, "internal", "settings", "testdata", "env-today.txt"))
		if err != nil {
			t.Fatalf("read env-today.txt: %v", err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if name := strings.TrimSpace(line); name != "" {
				envToday[name] = true
			}
		}

		// One corpus of every Go file under cmd/ and internal/, read once.
		var corpus strings.Builder
		for _, dir := range []string{"cmd", "internal"} {
			root := filepath.Join(repoRoot, dir)
			err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() || !strings.HasSuffix(path, ".go") {
					return nil
				}
				// #nosec G304,G122 -- path walks the repository's own cmd/ and internal/ trees at test time, never input.
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				corpus.Write(data)
				corpus.WriteByte('\n')
				return nil
			})
			if err != nil {
				t.Fatalf("walk %s: %v", dir, err)
			}
		}
		code := corpus.String()

		seen := make(map[string]bool)
		for _, name := range envVarRE.FindAllString(runModesText(t), -1) {
			if seen[name] {
				continue
			}
			seen[name] = true
			if envToday[name] {
				continue
			}
			if !strings.Contains(code, name) {
				t.Errorf("run-modes doc names env var %s, which is neither in internal/settings/testdata/env-today.txt nor read by any Go file under cmd/ or internal/", name)
			}
		}
	})
}

var (
	// mdLinkRE matches a markdown link's target, ignoring any fragment.
	mdLinkRE = regexp.MustCompile(`\[[^]]+\]\(([^)#\s]+)`)
	// hrefRE matches href attributes that are not same-page fragments.
	hrefRE = regexp.MustCompile(`href="([^"#]+)"`)
	// jsPathRE matches a repository-relative path assigned to a top-level
	// JavaScript constant (map.html builds its contract links from one).
	jsPathRE = regexp.MustCompile(`const [A-Z][A-Z0-9_]* = "(\.\./[^"]+)"`)
	// schemeRE matches targets that carry their own scheme (http:, https:,
	// mailto:), which point outside the repository.
	schemeRE = regexp.MustCompile(`^[a-z][a-z0-9+.-]*:`)
)

// TestEveryRelativeLinkResolves and the env-var check run as subtests of
// TestArchitectureDocsCoverRepo above.

// envVarRE matches SCREAMING_SNAKE_CASE names with at least one underscore,
// the shape every environment variable in this repository has.
var envVarRE = regexp.MustCompile(`\b[A-Z][A-Z0-9]{1,}(?:_[A-Z0-9]+)+\b`)

// runModesHeadingRE matches the "Run modes" section heading, with or without
// the repo's "N. " numbering prefix.
var runModesHeadingRE = regexp.MustCompile(`(?m)^## (?:\d+\. )?Run modes\s*$`)

// runModesText returns the text of the "Run modes" material: the section of
// overview.md between its "Run modes" heading and the next heading, plus
// map.html's RUNMODES data block (its run-modes panel renders from that).
func runModesText(t *testing.T) string {
	t.Helper()
	overview := archRead(t, "docs/architecture/overview.md")
	loc := runModesHeadingRE.FindStringIndex(overview)
	if loc == nil {
		t.Fatal("docs/architecture/overview.md has no \"## Run modes\" section")
	}
	rest := overview[loc[1]:]
	if next := strings.Index(rest, "\n## "); next >= 0 {
		rest = rest[:next]
	}
	m := archRead(t, "docs/architecture/map.html")
	const jsStart = "const RUNMODES"
	i := strings.Index(m, jsStart)
	if i < 0 {
		t.Fatal("docs/architecture/map.html has no RUNMODES data for its run-modes panel")
	}
	block := m[i:]
	if end := strings.Index(block, "];"); end >= 0 {
		block = block[:end]
	}
	return rest + "\n" + block
}
