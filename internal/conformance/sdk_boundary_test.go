package conformance_test

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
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

// sdkReferenceApp reports whether pkg is part of artctl's app side or apphost,
// the two reference apps which may use the SDK client and generated code.
func sdkReferenceApp(pkg string) bool {
	const mod = "github.com/laenenai/agent-runtime/"
	return pkg == mod+"cmd/artctl" || pkg == mod+"internal/cli" || strings.HasPrefix(pkg, mod+"internal/cli/") || apphostPackage(pkg)
}

func apphostPackage(pkg string) bool {
	const mod = "github.com/laenenai/agent-runtime/"
	return pkg == mod+"cmd/apphost" || pkg == mod+"apphost" || strings.HasPrefix(pkg, mod+"apphost/")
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

// TestRuntimeImportsOnlySDKCore proves the runtime shares only the SDK core,
// skillhash and skillhash/ucd from the SDK module. The one exception is
// artctl's app side, the SDK's reference app, which uses the SDK client and
// its generated code (TestNoProtoRegisteredTwice keeps that from colliding).
func TestRuntimeImportsOnlySDKCore(t *testing.T) {
	root := filepath.Join("..", "..")
	allowed := map[string]bool{
		sdkCore:                    true,
		sdkCore + "/skillhash":     true,
		sdkCore + "/skillhash/ucd": true,
	}
	for pkg, closures := range listWithDeps(t, root) {
		if sdkReferenceApp(pkg) {
			continue
		}
		for _, deps := range closures {
			for _, dep := range deps {
				if hasPrefixPath(dep, sdkModule) && !allowed[dep] {
					t.Errorf("%s depends on %s, want only %s, %s/skillhash or %s/skillhash/ucd from sdk/go", pkg, dep, sdkCore, sdkCore, sdkCore)
				}
			}
		}
	}
}

// protoFilesOfGenTree maps each generated package of one gen tree (tree, under
// the repository root) to the proto files its *.pb.go files say they register,
// read from protoc-gen-go's `source:` line. Packages without a .pb.go (the
// generated Connect clients) register nothing and stay absent. A .pb.go with
// no scannable source line fails the scan: the test's decision must rest on
// the real registration, never on a guess.
func protoFilesOfGenTree(t *testing.T, root, tree, importPrefix string) map[string]map[string]struct{} {
	t.Helper()
	out := map[string]map[string]struct{}{}
	err := filepath.WalkDir(filepath.Join(root, tree), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".pb.go") {
			return nil
		}
		body, err := os.ReadFile(path) //nolint:gosec // the repository's own generated file
		if err != nil {
			return err
		}
		var sources []string
		for _, line := range strings.Split(string(body), "\n") {
			if src, ok := strings.CutPrefix(strings.TrimSpace(line), "// source: "); ok {
				sources = append(sources, strings.TrimSpace(src))
			}
		}
		if len(sources) == 0 {
			return fmt.Errorf("%s: no protoc-gen-go source line", path)
		}
		rel, err := filepath.Rel(filepath.Join(root, tree), filepath.Dir(path))
		if err != nil {
			return err
		}
		pkg := importPrefix + "/" + filepath.ToSlash(rel)
		if out[pkg] == nil {
			out[pkg] = map[string]struct{}{}
		}
		for _, src := range sources {
			out[pkg][src] = struct{}{}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan the generated tree %s: %v", tree, err)
	}
	return out
}

// TestApphostImportsNoInternal proves apphost stays on the app side of the
// trust boundary in both production and test dependency closures.
func TestApphostImportsNoInternal(t *testing.T) {
	const mod = "github.com/laenenai/agent-runtime/"
	for pkg, closures := range listWithDeps(t, filepath.Join("..", "..")) {
		if !apphostPackage(pkg) {
			continue
		}
		for _, deps := range closures {
			for _, dep := range deps {
				if hasPrefixPath(dep, mod+"internal") || hasPrefixPath(dep, rootGen) {
					t.Errorf("%s depends on runtime-only package %s", pkg, dep)
				}
			}
		}
	}
}

// TestNothingImportsApphost proves the app-side packages remain one-way: the
// runtime cannot depend on apphost.
func TestNothingImportsApphost(t *testing.T) {
	const mod = "github.com/laenenai/agent-runtime/"
	for pkg, closures := range listWithDeps(t, filepath.Join("..", "..")) {
		if apphostPackage(pkg) {
			continue
		}
		for _, deps := range closures {
			for _, dep := range deps {
				if hasPrefixPath(dep, mod+"apphost") {
					t.Errorf("%s depends on app-side package %s", pkg, dep)
				}
			}
		}
	}
}

// TestNoProtoRegisteredTwiceCoversApphost proves the duplicate-proto guard
// cannot silently stop covering apphost's main package.
func TestNoProtoRegisteredTwiceCoversApphost(t *testing.T) {
	const apphostMain = "github.com/laenenai/agent-runtime/cmd/apphost"
	if _, ok := listWithDeps(t, filepath.Join("..", ".."))[apphostMain]; !ok {
		t.Errorf("TestNoProtoRegisteredTwice dependency list has no %s package", apphostMain)
	}
}

// TestOnlyConfigParsesYAML keeps direct YAML imports, including test-only
// decoding, inside apphost/config and the command's configuration boundary.
// Transitive dependencies on config itself are intentional.
func TestOnlyConfigParsesYAML(t *testing.T) {
	const mod = "github.com/laenenai/agent-runtime/"
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "list", "-test", "-f", "{{.ImportPath}}\t{{join .Imports \" \"}}\t{{join .TestImports \" \"}}\t{{join .XTestImports \" \"}}", "./...")
	cmd.Dir = filepath.Join("..", "..")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list apphost direct imports: %v\n%s", err, out)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		parts := strings.Split(line, "\t")
		pkg, _, _ := strings.Cut(parts[0], " ")
		pkg = strings.TrimSuffix(strings.TrimSuffix(pkg, ".test"), "_test")
		if !apphostPackage(pkg) || pkg == mod+"apphost/config" || pkg == mod+"cmd/apphost" {
			continue
		}
		for _, field := range parts[1:] {
			for _, dep := range strings.Fields(field) {
				if dep == "gopkg.in/yaml.v3" || hasPrefixPath(dep, "go.yaml.in/yaml") || hasPrefixPath(dep, "sigs.k8s.io/yaml") {
					t.Errorf("%s directly imports YAML package %s; only apphost/config may parse YAML", pkg, dep)
				}
			}
		}
	}
}

// TestSkillhashDepsStayMinimal keeps the public skill hash implementation
// independent of the runtime and of dependencies beyond Unicode normalisation.
func TestSkillhashDepsStayMinimal(t *testing.T) {
	root := filepath.Join("..", "..")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", "./...")
	cmd.Dir = filepath.Join(root, "sdk", "go", "core", "skillhash")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list skillhash dependencies: %v\n%s", err, out)
	}
	allowed := map[string]bool{
		sdkCore + "/skillhash":     true,
		sdkCore + "/skillhash/ucd": true,
	}
	for _, dep := range strings.Fields(string(out)) {
		if !allowed[dep] && !strings.HasPrefix(dep, "golang.org/x/text/") {
			t.Errorf("skillhash depends on %s, want only standard library, %s/skillhash, %s/skillhash/ucd and golang.org/x/text/...", dep, sdkCore, sdkCore)
		}
	}
}

// TestNoProtoRegisteredTwice proves no binary or test binary registers one
// proto file through both generated trees: the root module's and the SDK's
// gen packages each register the files they were generated from, and a second
// registration of the same file panics at init. Linking both trees is safe
// exactly when their file sets are disjoint — the operator surface ops.v1 is
// root-only by design (D3/D10) — so the check is per proto file, not per
// tree.
func TestNoProtoRegisteredTwice(t *testing.T) {
	root := filepath.Join("..", "..")
	rootFiles := protoFilesOfGenTree(t, root, filepath.Join("gen", "go"), rootGen)
	sdkFiles := protoFilesOfGenTree(t, root, filepath.Join("sdk", "go", "gen"), sdkGen)
	for pkg, closures := range listWithDeps(t, root) {
		for _, deps := range closures {
			registrations := map[string]string{} // proto file -> the tree that linked it
			for _, dep := range deps {
				files, tree := rootFiles, "root"
				switch {
				case hasPrefixPath(dep, rootGen):
				case hasPrefixPath(dep, sdkGen):
					files, tree = sdkFiles, "sdk"
				default:
					continue
				}
				for file := range files[dep] {
					if prev, dup := registrations[file]; dup && prev != tree {
						t.Errorf("%s links proto file %s from both gen trees; it would register twice", pkg, file)
					}
					registrations[file] = tree
				}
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
