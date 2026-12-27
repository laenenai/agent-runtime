package conformance_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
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

// htmlCommentRE matches an HTML comment. A comment is never rendered, so a
// name, link or env var that lives only inside one does not cover the page:
// archRead removes comments before any matching happens.
var htmlCommentRE = regexp.MustCompile(`(?s)<!--.*?-->`)

// archRead reads one architecture file relative to the repository root, with
// HTML comments removed. Script and style blocks are kept on purpose: the
// pages render their data tables (binaries, ADR index, run modes) from
// JavaScript string data through innerHTML, so a name inside a script block
// is visible on the page — only an HTML comment provably is not.
func archRead(t *testing.T, rel string) string {
	t.Helper()
	// #nosec G304 -- rel is one of this test's own architecture files, never input.
	data, err := os.ReadFile(filepath.Join(repoRoot, rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return htmlCommentRE.ReplaceAllString(string(data), "")
}

// archNames reports whether page contains needle as a whole word: neither
// the byte before a match nor the byte after it may be able to continue a
// name. A plain substring check is not enough: cmd/sandboxd-lab must not
// satisfy the check for cmd/sandboxd, a link to 0001-x.mdx must not satisfy
// the check for 0001-x.md, and xcmd/zzz must not satisfy the check for
// cmd/zzz.
func archNames(page, needle string) bool {
	for i := 0; ; {
		j := strings.Index(page[i:], needle)
		if j < 0 {
			return false
		}
		start := i + j
		end := start + len(needle)
		if (start == 0 || !isNameByte(page[start-1])) &&
			(end >= len(page) || !isNameByte(page[end])) {
			return true
		}
		i = end
	}
}

// isNameByte reports whether c can continue a directory name.
func isNameByte(c byte) bool {
	return c == '-' || c == '_' ||
		(c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// TestArchNamesWholeWord pins archNames' whole-word rule at both boundaries:
// the byte before a match must not be able to continue a name either, so a
// page that names only xcmd/zzz does not satisfy the check for cmd/zzz and
// a directory renamed that way in the docs still fails the guard.
func TestArchNamesWholeWord(t *testing.T) {
	for _, tc := range []struct {
		page, needle string
		want         bool
	}{
		{"cmd/zzz", "cmd/zzz", true},
		{"see cmd/zzz here", "cmd/zzz", true},
		{"(cmd/zzz)", "cmd/zzz", true},
		{"cmd/zzz-lab", "cmd/zzz", false},
		{"cmd/zzz2", "cmd/zzz", false},
		{"cmd/zzz-x/zzz", "cmd/zzz", false},
		{"xcmd/zzz", "cmd/zzz", false},
		{"xcmd/zzz names cmd/zzz too", "cmd/zzz", true},
		{"no match at all", "cmd/zzz", false},
	} {
		if got := archNames(tc.page, tc.needle); got != tc.want {
			t.Errorf("archNames(%q, %q) = %v, want %v", tc.page, tc.needle, got, tc.want)
		}
	}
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
			if name := e.Name(); !archNames(m, "cmd/"+name) {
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
			// the relative path ../adr/<file>, matched as a whole word so a
			// longer file name cannot stand in for the real one.
			if !archNames(m, "../adr/"+name) {
				t.Errorf("docs/architecture/map.html does not link docs/adr/%s", name)
			}
			linked++
		}
		if linked == 0 {
			t.Fatal("docs/adr contains no ADR files: the worktree is incomplete")
		}
		if !archNames(m, "../adr/README.md") {
			t.Error("docs/architecture/map.html does not link the ADR index (docs/adr/README.md)")
		}
	})

	t.Run("relative links resolve", func(t *testing.T) {
		base := filepath.Join(repoRoot, "docs", "architecture")
		for _, rel := range archFiles {
			text := archRead(t, rel)
			var targets []string
			for _, match := range mdLinkRE.FindAllStringSubmatch(text, -1) {
				targets = append(targets, match[1])
			}
			for _, match := range hrefRE.FindAllStringSubmatch(text, -1) {
				for _, g := range match[1:] {
					if g != "" {
						targets = append(targets, g)
						break
					}
				}
			}
			for _, match := range jsPathRE.FindAllStringSubmatch(text, -1) {
				targets = append(targets, match[1])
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

		// Every identifier and string literal in the Go under cmd/ and
		// internal/, parsed once. Comments are dropped by the parser, so an
		// env var named only in a Go comment does not exist.
		idents := make(map[string]bool)
		var literals strings.Builder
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
				fset := token.NewFileSet()
				file, err := parser.ParseFile(fset, path, nil, 0)
				if err != nil {
					return err
				}
				ast.Inspect(file, func(n ast.Node) bool {
					switch x := n.(type) {
					case *ast.Ident:
						idents[x.Name] = true
					case *ast.BasicLit:
						if x.Kind != token.STRING {
							return true
						}
						if v, err := strconv.Unquote(x.Value); err == nil {
							literals.WriteString(v)
						} else {
							literals.WriteString(x.Value)
						}
						literals.WriteByte('\n')
					}
					return true
				})
				return nil
			})
			if err != nil {
				t.Fatalf("walk %s: %v", dir, err)
			}
		}
		codeLiterals := literals.String()

		seen := make(map[string]bool)
		for _, name := range envVarRE.FindAllString(runModesText(t), -1) {
			if seen[name] {
				continue
			}
			seen[name] = true
			if envToday[name] {
				continue
			}
			if idents[name] || strings.Contains(codeLiterals, name) {
				continue
			}
			t.Errorf("run-modes doc names env var %s, which is neither in internal/settings/testdata/env-today.txt nor an identifier or string literal in any Go file under cmd/ or internal/", name)
		}
	})
}

var (
	// mdLinkRE matches a markdown link's target, ignoring any fragment.
	mdLinkRE = regexp.MustCompile(`\[[^]]+\]\(([^)#\s]+)`)
	// hrefRE matches href attributes in either quote style, ignoring
	// same-page fragments; the target is whichever alternative matched.
	// (RE2 has no backreferences, so the two quote styles are an
	// alternation with one capture group each.)
	hrefRE = regexp.MustCompile(`href=(?:"([^"#]+)"|'([^'#]+)')`)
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
