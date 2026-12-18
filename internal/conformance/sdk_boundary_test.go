package conformance_test

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func goListDeps(t *testing.T, dir string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "list", "-deps", "./...")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps ./... in %s: %v\n%s", dir, err, out)
	}
	var deps []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			deps = append(deps, line)
		}
	}
	return deps
}

// TestSDKImportsNoRuntimeInternals proves the SDK module is standalone: its
// dependency graph contains no runtime internals and no root generated code.
func TestSDKImportsNoRuntimeInternals(t *testing.T) {
	root := filepath.Join("..", "..")
	deps := goListDeps(t, filepath.Join(root, "sdk", "go"))
	for _, dep := range deps {
		if dep == "github.com/laenenai/agent-runtime/internal" ||
			strings.HasPrefix(dep, "github.com/laenenai/agent-runtime/internal/") ||
			dep == "github.com/laenenai/agent-runtime/gen" ||
			strings.HasPrefix(dep, "github.com/laenenai/agent-runtime/gen/") {
			t.Errorf("sdk/go imports runtime-only package %s", dep)
		}
	}
}

// TestRuntimeImportsOnlySDKCore proves the runtime shares the SDK's signing
// core and nothing else from the SDK module: generated code registered twice
// would collide at init.
func TestRuntimeImportsOnlySDKCore(t *testing.T) {
	root := filepath.Join("..", "..")
	const sdkPrefix = "github.com/laenenai/agent-runtime/sdk/go"
	const corePkg = sdkPrefix + "/core"
	deps := goListDeps(t, root)
	for _, dep := range deps {
		if dep != sdkPrefix && !strings.HasPrefix(dep, sdkPrefix+"/") {
			continue
		}
		if dep != corePkg {
			t.Errorf("root module imports %s, want only %s from sdk/go", dep, corePkg)
		}
	}
}

// TestOneJCSImplementation proves sdk/go/core is the runtime's single JCS
// canonicaliser: no Go file elsewhere in the repository defines one.
func TestOneJCSImplementation(t *testing.T) {
	root := filepath.Join("..", "..")
	coreDir := filepath.Join(root, "sdk", "go", "core")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || filepath.Clean(path) == filepath.Clean(coreDir) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		if !strings.HasSuffix(path, "_test.go") && file.Name.Name == "jcs" {
			t.Errorf("%s defines a second jcs package", path)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if strings.EqualFold(fn.Name.Name, "canonicalize") {
				t.Errorf("%s defines %s outside sdk/go/core", path, fn.Name.Name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repository: %v", err)
	}
}
