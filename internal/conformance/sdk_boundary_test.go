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

// sdkModule is the Go SDK's module path; sdkCore is the one package of it the
// runtime itself shares.
const (
	sdkModule = "github.com/laenenai/agent-runtime/sdk/go"
	sdkCore   = sdkModule + "/core"
	rootGen   = "github.com/laenenai/agent-runtime/gen/go"
	sdkGen    = sdkModule + "/gen"
)

// sdkReferenceApp reports whether pkg is part of artctl's app side, the Go
// SDK's reference app (cmd/artctl and internal/cli/...). Only it may use the
// SDK beyond sdk/go/core.
func sdkReferenceApp(pkg string) bool {
	const mod = "github.com/laenenai/agent-runtime/"
	return pkg == mod+"cmd/artctl" || pkg == mod+"internal/cli" || strings.HasPrefix(pkg, mod+"internal/cli/")
}

// hasPrefixPath reports whether pkg is prefix or a package under it.
func hasPrefixPath(pkg, prefix string) bool {
	return pkg == prefix || strings.HasPrefix(pkg, prefix+"/")
}

// listWithDeps lists every package of the root module and every test variant
// with its full dependency closure. A test variant is named for the package it
// tests: "p [p.test]", "p_test [p.test]" and "p.test" all become p.
func listWithDeps(t *testing.T, dir string) map[string][][]string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "list", "-test", "-f", "{{.ImportPath}}\t{{join .Deps \" \"}}", "./...")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -test ./... in %s: %v", dir, err)
	}
	pkgs := map[string][][]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		name, deps, _ := strings.Cut(line, "\t")
		name, _, _ = strings.Cut(name, " ")
		name = strings.TrimSuffix(strings.TrimSuffix(name, ".test"), "_test")
		pkgs[name] = append(pkgs[name], strings.Fields(deps))
	}
	return pkgs
}

// TestRuntimeImportsOnlySDKCore proves the runtime shares the SDK's signing
// core and nothing else from the SDK module. The one exception is artctl's app
// side, the SDK's reference app, which uses the SDK client and its generated
// code (TestNoProtoRegisteredTwice keeps that from colliding).
func TestRuntimeImportsOnlySDKCore(t *testing.T) {
	root := filepath.Join("..", "..")
	for pkg, closures := range listWithDeps(t, root) {
		if sdkReferenceApp(pkg) {
			continue
		}
		for _, deps := range closures {
			for _, dep := range deps {
				if hasPrefixPath(dep, sdkModule) && dep != sdkCore {
					t.Errorf("%s depends on %s, want only %s from sdk/go", pkg, dep, sdkCore)
				}
			}
		}
	}
}

// TestNoProtoRegisteredTwice proves no binary or test binary links both the
// root module's generated code and the SDK's: they register the same proto
// files, and a second registration panics at init.
func TestNoProtoRegisteredTwice(t *testing.T) {
	root := filepath.Join("..", "..")
	for pkg, closures := range listWithDeps(t, root) {
		for _, deps := range closures {
			var rootDep, sdkDep string
			for _, dep := range deps {
				switch {
				case hasPrefixPath(dep, rootGen):
					rootDep = dep
				case hasPrefixPath(dep, sdkGen):
					sdkDep = dep
				}
			}
			if rootDep != "" && sdkDep != "" {
				t.Errorf("%s links both %s and %s; the same protos would register twice", pkg, rootDep, sdkDep)
			}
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
