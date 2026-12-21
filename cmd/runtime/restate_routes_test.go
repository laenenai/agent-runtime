package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// restateRouteBuilders are the only functions whose code may spell a
// "/restate/..." ingress path: the ingress client's two methods. Any other
// Go code outside a test builds no such path.
var restateRouteBuilders = map[string]bool{
	"internal/restatex/ingress.go:(*Ingress).ResolveAwakeable": true,
	"internal/restatex/ingress.go:(*Ingress).WorkflowOutput":   true,
}

// temporaryRestateRouteCallers are the production call sites, outside a
// Restate invocation's own context, that reach a /restate/* ingress route
// (an awakeable resolve) through the ingress client. TEMPORARY (Kin, R3
// plan option a): the ingress guard never forwards these routes, so these
// callers still use the direct ingress. R3 Task 16f removes all three, and
// this list must then be EMPTY; nothing may be added to it.
var temporaryRestateRouteCallers = map[string]int{
	// 16f removes it: ApprovalDelivery/Deliver resolves the run's approval
	// awakeable through the ingress.
	"internal/agent/approval_delivery.go:(*ApprovalDelivery).Deliver": 1,
	// 16f removes it: the in-flight stopper's app stop resolves the
	// cancelled approval's awakeable.
	"internal/agent/inflight.go:stopAppInFlight": 1,
	// 16f removes it: an operator's stop of a pending approval resolves its
	// awakeable.
	"internal/agent/approval.go:(*durableRun).trackApproval": 1,
}

// restateRouteMethods are the ingress client's methods that address a
// /restate/* route. The Restate SDK's restate.ResolveAwakeable runs inside
// an invocation and never touches the ingress; it is not one of these.
var restateRouteMethods = map[string]bool{"ResolveAwakeable": true, "WorkflowOutput": true}

// TestNoRestateRoutesOutsideGuard (R3 Task 16h, Kin): no Go code outside the
// test files builds a /restate/ ingress path except the ingress client's
// own two methods, and nothing calls those methods except the temporary,
// listed call sites, each exactly as often as listed. A listed site that no
// longer calls is a failure too, so the list shrinks as 16f lands.
func TestNoRestateRoutesOutsideGuard(t *testing.T) {
	t.Parallel()
	builders, callers := scanRestateRoutes(t, "../..")
	for _, b := range builders {
		if !restateRouteBuilders[b] {
			t.Errorf("%s builds a /restate/ ingress path; only the ingress client may, and the guard never forwards it", b)
		}
	}
	for site, n := range callers {
		if want := temporaryRestateRouteCallers[site]; n != want {
			t.Errorf("%s calls a /restate/* ingress route %d time(s), allowed %d: the guard refuses these routes, and the temporary list only shrinks (16f empties it)", site, n, want)
		}
	}
	for site := range temporaryRestateRouteCallers {
		if _, ok := callers[site]; !ok {
			t.Errorf("%s is listed in temporaryRestateRouteCallers but no longer calls: remove it", site)
		}
	}
}

// scanRestateRoutes parses every non-test Go file under root (cmd, internal,
// sdk) and returns the functions holding a /restate/ path literal and the
// call counts of the ingress client's /restate/ methods, by
// "file:function". The guard itself (internal/ingressguard/ingressguard.go)
// names "restate" only to refuse it and is skipped.
func scanRestateRoutes(t *testing.T, root string) (builders []string, callers map[string]int) {
	t.Helper()
	callers = map[string]int{}
	seen := map[string]bool{}
	fset := token.NewFileSet()
	for _, dir := range []string{"cmd", "internal", "sdk"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			if rel == "internal/ingressguard/ingressguard.go" {
				return nil
			}
			f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return fmt.Errorf("parse %s: %w", rel, err)
			}
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok {
					// A package-level literal: name it by the file.
					ast.Inspect(decl, func(n ast.Node) bool {
						if lit, ok := n.(*ast.BasicLit); ok && isRestateRouteLiteral(lit) && !seen[rel+":<package>"] {
							seen[rel+":<package>"] = true
							builders = append(builders, rel+":<package>")
						}
						_, isImport := n.(*ast.ImportSpec)
						return !isImport
					})
					continue
				}
				site := rel + ":" + funcName(fn)
				ast.Inspect(fn, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.BasicLit:
						if isRestateRouteLiteral(n) && !seen[site] {
							seen[site] = true
							builders = append(builders, site)
						}
					case *ast.CallExpr:
						sel, ok := n.Fun.(*ast.SelectorExpr)
						if !ok || !restateRouteMethods[sel.Sel.Name] {
							return true
						}
						if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "restate" {
							return true // the SDK, inside an invocation
						}
						callers[site]++
					}
					return true
				})
			}
			return nil
		})
		if err != nil && !strings.Contains(err.Error(), "no such file") {
			t.Fatalf("scan %s: %v", dir, err)
		}
	}
	sort.Strings(builders)
	return builders, callers
}

// isRestateRouteLiteral reports whether a string literal spells, or is a
// piece of, a /restate/* ingress path.
func isRestateRouteLiteral(lit *ast.BasicLit) bool {
	if lit.Kind != token.STRING {
		return false
	}
	s, err := strconv.Unquote(lit.Value)
	if err != nil {
		return false
	}
	return strings.Contains(s, "/restate/") || strings.HasSuffix(s, "/restate") || s == "restate/" ||
		strings.Contains(s, "awakeables")
}

// funcName is "Name" or "(*Recv).Name" / "(Recv).Name".
func funcName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	switch r := fn.Recv.List[0].Type.(type) {
	case *ast.StarExpr:
		if id, ok := r.X.(*ast.Ident); ok {
			return "(*" + id.Name + ")." + fn.Name.Name
		}
	case *ast.Ident:
		return "(" + r.Name + ")." + fn.Name.Name
	}
	return fn.Name.Name
}
