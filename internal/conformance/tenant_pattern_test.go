package conformance_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"testing"
)

func regexpPattern(t *testing.T, path, variable string) string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	var found string
	ast.Inspect(file, func(node ast.Node) bool {
		value, ok := node.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, name := range value.Names {
			if name.Name != variable || i >= len(value.Values) {
				continue
			}
			call, ok := value.Values[i].(*ast.CallExpr)
			if !ok || len(call.Args) != 1 {
				continue
			}
			literal, ok := call.Args[0].(*ast.BasicLit)
			if !ok {
				continue
			}
			pattern, err := strconv.Unquote(literal.Value)
			if err != nil {
				t.Fatalf("unquote %s pattern: %v", variable, err)
			}
			found = pattern
		}
		return true
	})
	if found == "" {
		t.Fatalf("%s has no regexp.MustCompile literal for %s", path, variable)
	}
	return found
}

func TestTenantPatternInSync(t *testing.T) {
	root := filepath.Join("..", "..")
	apphost := regexpPattern(t, filepath.Join(root, "apphost", "domain", "names.go"), "tenantPattern")
	sdk := regexpPattern(t, filepath.Join(root, "sdk", "go", "core", "jws.go"), "contractIDRE")
	if apphost != sdk {
		t.Errorf("tenant pattern mismatch: apphost %q, sdk/go/core %q", apphost, sdk)
	}
}
