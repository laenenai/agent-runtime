package conformance_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestNoKinIdentifiers is a temporary guard for Task 3: no Go identifier under
// internal/ or cmd/ names Kin. The signed-object typ constant strings are
// allowed until Task 1 renames them; app-chosen values (audiences and
// endpoints) and the contract references are allowed because Task 1 owns them.
func TestNoKinIdentifiers(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..")
	var violations []string
	for _, dir := range []string{"internal", "cmd"} {
		base := filepath.Join(root, dir)
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			// This test names Kin in its own helpers and messages.
			if filepath.Base(path) == "no_kin_test.go" {
				return nil
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			isTest := strings.HasSuffix(path, "_test.go")
			ast.Inspect(file, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.Ident:
					if isKinIdentifier(node.Name) {
						violations = append(violations, fset.Position(node.Pos()).String()+": identifier "+node.Name)
					}
				case *ast.BasicLit:
					if isTest || node.Kind != token.STRING {
						return true
					}
					v, err := strconv.Unquote(node.Value)
					if err != nil {
						return true
					}
					if containsKinName(v) && !allowedKinString(v) {
						violations = append(violations, fset.Position(node.Pos()).String()+": string "+node.Value)
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", base, err)
		}
	}
	for _, v := range violations {
		t.Errorf("Kin name remains at %s", v)
	}
}

// isKinIdentifier reports whether name is a Go identifier that names Kin. Words
// containing the letters "kin" (Kind, working, thinking, ...) are not app names.
func isKinIdentifier(name string) bool {
	if strings.Contains(name, "Kind") || strings.Contains(name, "kind") {
		return false
	}
	if name == "kinauth" || name == "kinclient" || name == "kinfake" {
		return true
	}
	if strings.HasPrefix(name, "Kin") || strings.HasPrefix(name, "kin") {
		return true
	}
	return strings.Contains(name, "Kin")
}

// containsKinName reports whether s contains the app name in a form that names
// the app: hyphenated tokens, a colon namespace, or a bare "kin" word.
func containsKinName(s string) bool {
	if strings.Contains(s, "Kin") {
		return true
	}
	for i := 0; i+3 <= len(s); i++ {
		if s[i:i+3] != "kin" {
			continue
		}
		beforeOK := i == 0 || !isIdentByte(s[i-1])
		afterOK := i+3 == len(s) || !isIdentByte(s[i+3])
		if beforeOK && afterOK {
			return true
		}
	}
	return false
}

func isIdentByte(b byte) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// allowedKinString reports whether s is one of the strings that may still carry
// the old app name: the typ constants (Task 1 renames them), app-chosen
// audiences (contract §12.5 exempts them), the contract paths, and the replay
// key namespace.
func allowedKinString(s string) bool {
	switch s {
	case "kin-thread-settings+jwt", "kin-message+jwt", "kin-approval+jwt", "kin-control+jwt",
		"kin-skills", "kin-agents", "kin-memory", "kin-files",
		"kin-skills-v1", "kin:":
		return true
	}
	return strings.Contains(s, "contracts/kin-skills-v1") || strings.Contains(s, "/kin.threads.v1") ||
		strings.Contains(s, "kin-issuers")
}
