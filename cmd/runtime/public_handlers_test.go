package main

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/sandbox/bridge"
)

// The guardrails of R3 Task 16g: public means signed, with no exceptions.

// unsignedPublicHandlers is the allow-list of public handlers that do not
// require a signed caller. It is EMPTY, and stays empty: any entry needs Kin's
// written approval, quoted here with its date and reason, next to the entry.
var unsignedPublicHandlers = map[string]string{}

// unkeyedPublicHandlers are the public handlers whose target has no Restate
// key, so their caller token's key claim is empty. Every other public handler
// is a gate in front of a keyed object or workflow and must bind the target
// key in its token.
var unkeyedPublicHandlers = map[string]bool{
	"AppControl/Cancel":            true, // AppControl is an unkeyed service
	"AppControl/EndThread":         true,
	"ApprovalDeliveryGate/Deliver": true, // forwards to the unkeyed ApprovalDelivery
}

const modulePath = "github.com/laenenai/agent-runtime/"

// repoRoot is the module root, from cmd/runtime.
func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// parsedPackage is the non-test Go source of one package directory.
type parsedPackage struct {
	files  []*ast.File
	consts map[string]string        // package-level string constants
	vars   map[string]ast.Expr      // package-level var initialisers
	funcs  map[string]*ast.FuncDecl // "Recv.Name" (Recv without *) or "Name"
}

func parsePackageDir(t *testing.T, dir string) *parsedPackage {
	t.Helper()
	fset := token.NewFileSet()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	p := &parsedPackage{consts: map[string]string{}, vars: map[string]ast.Expr{}, funcs: map[string]*ast.FuncDecl{}}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		p.files = append(p.files, f)
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, n := range vs.Names {
						if i >= len(vs.Values) {
							continue
						}
						if d.Tok == token.CONST {
							if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
								if s, err := strconv.Unquote(lit.Value); err == nil {
									p.consts[n.Name] = s
								}
							}
						}
						if d.Tok == token.VAR {
							p.vars[n.Name] = vs.Values[i]
						}
					}
				}
			case *ast.FuncDecl:
				p.funcs[funcKey(d)] = d
			}
		}
	}
	return p
}

func funcKey(d *ast.FuncDecl) string {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return d.Name.Name
	}
	typ := d.Recv.List[0].Type
	if star, ok := typ.(*ast.StarExpr); ok {
		typ = star.X
	}
	if id, ok := typ.(*ast.Ident); ok {
		return id.Name + "." + d.Name.Name
	}
	return d.Name.Name
}

// stringValue resolves a string literal or a package-level string constant.
func (p *parsedPackage) stringValue(e ast.Expr) (string, bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(v.Value)
		return s, err == nil
	case *ast.Ident:
		s, ok := p.consts[v.Name]
		return s, ok
	}
	return "", false
}

// audienceOf resolves the aud argument of callerauth.Require: a
// package-level var whose initialiser is callerauth.Audience(service,
// handler), or that call inline.
func (p *parsedPackage) audienceOf(e ast.Expr) (string, bool) {
	if id, ok := e.(*ast.Ident); ok {
		init, ok := p.vars[id.Name]
		if !ok {
			return "", false
		}
		e = init
	}
	call, ok := e.(*ast.CallExpr)
	if !ok || !isSelector(call.Fun, "callerauth", "Audience") || len(call.Args) != 2 {
		return "", false
	}
	svc, ok1 := p.stringValue(call.Args[0])
	h, ok2 := p.stringValue(call.Args[1])
	if !ok1 || !ok2 {
		return "", false
	}
	return callerauth.Audience(svc, h), true
}

func isSelector(e ast.Expr, pkg, name string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == pkg
}

// requireCall returns the callerauth.Require call a handler body opens with:
// its first statement must be `if err := callerauth.Require(...); err != nil
// { return ... }`, so nothing runs before the caller check.
func requireCall(fn *ast.FuncDecl) (*ast.CallExpr, bool) {
	if fn.Body == nil || len(fn.Body.List) == 0 {
		return nil, false
	}
	ifs, ok := fn.Body.List[0].(*ast.IfStmt)
	if !ok || ifs.Init == nil {
		return nil, false
	}
	as, ok := ifs.Init.(*ast.AssignStmt)
	if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
		return nil, false
	}
	errID, ok := as.Lhs[0].(*ast.Ident)
	if !ok {
		return nil, false
	}
	call, ok := as.Rhs[0].(*ast.CallExpr)
	if !ok || !isSelector(call.Fun, "callerauth", "Require") || len(call.Args) != 4 {
		return nil, false
	}
	cond, ok := ifs.Cond.(*ast.BinaryExpr)
	if !ok || cond.Op != token.NEQ {
		return nil, false
	}
	if x, ok := cond.X.(*ast.Ident); !ok || x.Name != errID.Name {
		return nil, false
	}
	if y, ok := cond.Y.(*ast.Ident); !ok || y.Name != "nil" {
		return nil, false
	}
	if len(ifs.Body.List) != 1 {
		return nil, false
	}
	if _, ok := ifs.Body.List[0].(*ast.ReturnStmt); !ok {
		return nil, false
	}
	return call, true
}

// publicHandlerReceivers maps each registered service name to the Go type
// that serves it, from the same restateServices the definitions come from.
func publicHandlerReceivers(t *testing.T) map[string]reflect.Type {
	t.Helper()
	out := map[string]reflect.Type{}
	v := reflect.ValueOf(testRestateServices())
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		named, ok := f.Interface().(interface{ ServiceName() string })
		if !ok {
			t.Fatalf("restateServices.%s has no ServiceName", v.Type().Field(i).Name)
		}
		out[named.ServiceName()] = f.Type().Elem()
	}
	return out
}

// TestNoUnsignedPublicHandlers (R3 Task 16g): every handler the runtime
// registers as public (the same registration TestRestateHandlersIngressVisibility
// reads) is a gate: its body opens with callerauth.Require for its own
// "Service/Handler" audience and, unless its target is unkeyed, a non-empty
// key claim; and that audience is in requiredCallers and in permittedCallers
// for the same role. The allow-list of unsigned public handlers is empty.
func TestNoUnsignedPublicHandlers(t *testing.T) {
	if len(unsignedPublicHandlers) != 0 {
		t.Fatalf("unsignedPublicHandlers must be empty (public means signed); it lists %v", unsignedPublicHandlers)
	}
	root := repoRoot(t)
	receivers := publicHandlerReceivers(t)
	required := map[string][]callerauth.Role{}
	for _, need := range requiredCallers() {
		required[need.aud] = append(required[need.aud], need.role)
	}
	permitted := permittedCallers()
	packages := map[string]*parsedPackage{}
	checked := 0
	for _, def := range restateDefinitions(testRestateServices()) {
		for name, h := range def.Handlers() {
			private := h.GetOptions().IngressPrivate
			if private == nil || *private {
				continue
			}
			id := def.Name() + "/" + name
			checked++
			typ, ok := receivers[def.Name()]
			if !ok {
				t.Errorf("%s: no receiver type for service %s", id, def.Name())
				continue
			}
			pkgPath := typ.PkgPath()
			if !strings.HasPrefix(pkgPath, modulePath) {
				t.Errorf("%s: receiver %s is outside the module", id, typ)
				continue
			}
			dir := filepath.Join(root, strings.TrimPrefix(pkgPath, modulePath))
			pkg, ok := packages[dir]
			if !ok {
				pkg = parsePackageDir(t, dir)
				packages[dir] = pkg
			}
			fn, ok := pkg.funcs[typ.Name()+"."+name]
			if !ok {
				t.Errorf("%s: method %s.%s not found in %s", id, typ.Name(), name, dir)
				continue
			}
			call, ok := requireCall(fn)
			if !ok {
				t.Errorf("%s is public but does not open with `if err := callerauth.Require(...); err != nil { return ... }`", id)
				continue
			}
			aud, ok := pkg.audienceOf(call.Args[2])
			if !ok {
				t.Errorf("%s: callerauth.Require's audience is not a callerauth.Audience(service, handler) the test can resolve", id)
				continue
			}
			if aud != id {
				t.Errorf("%s: callerauth.Require checks audience %q, want its own %q", id, aud, id)
			}
			key, isLit := pkg.stringValue(call.Args[3])
			switch {
			case unkeyedPublicHandlers[id] && (!isLit || key != ""):
				t.Errorf("%s targets an unkeyed service; its key claim must be empty", id)
			case !unkeyedPublicHandlers[id] && isLit:
				t.Errorf("%s forwards to a keyed target; its key claim must be the target key, not %q", id, key)
			}
			roles := required[id]
			if len(roles) == 0 {
				t.Errorf("%s: no requiredCallers entry", id)
			}
			for _, role := range roles {
				if !permitted[role][id] {
					t.Errorf("%s: required for %s but not in permittedCallers", id, role)
				}
			}
		}
	}
	if checked < len(publicHandlers) {
		t.Fatalf("checked %d public handlers, want %d", checked, len(publicHandlers))
	}
}

// TestDevCertsRegistryMatchesRequiredCallers (R3 Task 16g): the development
// registry scripts/dev-certs.sh writes lists, for each role, exactly the
// handlers production requires of it, so a dev stack exercises every signed
// path.
func TestDevCertsRegistryMatchesRequiredCallers(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "dev-certs.sh"))
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`"(apigw|runtime-internal|bridge)":\{"keys":\{[^}]*\},"allow":(\[[^\]]*\])\}`)
	got := map[callerauth.Role][]string{}
	for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
		var allow []string
		if err := json.Unmarshal([]byte(m[2]), &allow); err != nil {
			t.Fatalf("dev-certs.sh allow list for %s: %v", m[1], err)
		}
		sort.Strings(allow)
		got[callerauth.Role(m[1])] = allow
	}
	want := map[callerauth.Role][]string{}
	for _, need := range requiredCallers() {
		want[need.role] = append(want[need.role], need.aud)
	}
	for _, role := range callerauth.Roles() {
		sort.Strings(want[role])
		if strings.Join(got[role], ",") != strings.Join(want[role], ",") {
			t.Errorf("dev-certs.sh lists %s for %v, want %v", role, got[role], want[role])
		}
	}
}

// idempotentCalls are the calls that send an idempotency key to a Restate
// handler, with the index of the key argument. A Restate idempotency key also
// caches a refusal for a day, so a key an outsider can compute is a key an
// outsider can squat with an unsigned call.
var idempotentCalls = map[string]int{
	"SendIdempotent":    4, // (ctx, service, key, handler, idempotencyKey, in)
	"CallIdempotent":    4, // (ctx, service, key, handler, idempotencyKey, in, out)
	"CallDeliverResult": 2, // session.CallDeliverResult(ctx, c, idempotencyKey, ...)
	"CallRunAbandon":    3, // agent.CallRunAbandon(ctx, c, runID, idempotencyKey, won)
}

// idempotencyKeyBuilders are the only functions whose result may be sent as
// an idempotency key, each with what makes it unguessable and the test that
// shows it.
var idempotencyKeyBuilders = map[string]string{
	// agent: "abandon:<run>:<hour>:<MAC>", MAC = HMAC under an HKDF subkey of
	// the runtime's tenancy-tag secret (modelkeys TestAbandonKeyMAC).
	"internal/agent:abandonIdempotencyKey": "HMAC (agent-runtime/abandon-idempotency/v1)",
	// bridge: SHA-256 over the raw result, which carries the command's secret
	// random id (bridge TestRestateIngressIdempotencyKey; checked below).
	"internal/sandbox/bridge:IdempotencyKey": "hash over the secret command id",
}

// idempotencyKeyPassThrough are wrappers that only pass their own parameter
// on; their callers are checked instead.
var idempotencyKeyPassThrough = map[string]string{
	"internal/sandbox/session:CallDeliverResult": "idempotencyKey",
	"internal/agent:CallRunAbandon":              "idempotencyKey",
}

// TestPublicIdempotencyKeysUnguessable (R3 Task 16g): every idempotency key
// the code sends (every SendIdempotent, CallIdempotent and their wrappers, in
// non-test code under cmd/ and internal/) is the result of a registered key
// builder, whose key carries a secret (an HMAC) or a hash over secret-bearing
// content, or is empty (no key). A new call site with any other key fails
// here.
func TestPublicIdempotencyKeysUnguessable(t *testing.T) {
	root := repoRoot(t)
	sites := 0
	for _, top := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, filepath.Dir(path))
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					name := calleeName(call.Fun)
					idx, ok := idempotentCalls[name]
					if !ok || idx >= len(call.Args) {
						return true
					}
					sites++
					where := rel + ":" + fn.Name.Name + " (" + name + ")"
					if !keyArgOK(rel, fn, call.Args[idx]) {
						t.Errorf("%s sends an idempotency key that is not from a registered builder (idempotencyKeyBuilders): a key an outsider can compute lets them cache a refusal under it", where)
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if sites < 3 {
		t.Fatalf("found only %d idempotent call sites; the scan is broken", sites)
	}

	// The bridge's builder is a hash over the raw result: a different raw
	// result (another secret command id) gives another key, and the key does
	// not carry the stream sequence or the result in clear.
	raw := []byte(`{"command_id":"cmd-SECRET-1"}`)
	key := bridge.IdempotencyKey("kid", 42, raw)
	if key == bridge.IdempotencyKey("kid", 42, []byte(`{"command_id":"cmd-SECRET-2"}`)) {
		t.Error("bridge.IdempotencyKey does not depend on the secret-bearing result")
	}
	if strings.Contains(key, "SECRET") || strings.Contains(key, ":42") {
		t.Errorf("bridge.IdempotencyKey %q carries its input in clear", key)
	}
}

func calleeName(e ast.Expr) string {
	switch f := e.(type) {
	case *ast.SelectorExpr:
		return f.Sel.Name
	case *ast.Ident:
		return f.Name
	}
	return ""
}

// keyArgOK reports whether arg, the key argument of an idempotent call inside
// fn in package dir rel, is a registered builder's result, the empty string,
// or a registered pass-through's own parameter.
func keyArgOK(rel string, fn *ast.FuncDecl, arg ast.Expr) bool {
	if lit, ok := arg.(*ast.BasicLit); ok && lit.Value == `""` {
		return true
	}
	if isBuilderCall(rel, arg) {
		return true
	}
	id, ok := arg.(*ast.Ident)
	if !ok {
		return false
	}
	if param, ok := idempotencyKeyPassThrough[rel+":"+fn.Name.Name]; ok && param == id.Name && isParam(fn, id.Name) {
		return true
	}
	// A local variable: every assignment to it must be a builder call or "".
	assigned := 0
	good := true
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for i, l := range as.Lhs {
			lid, ok := l.(*ast.Ident)
			if !ok || lid.Name != id.Name {
				continue
			}
			assigned++
			var rhs ast.Expr
			switch {
			case len(as.Rhs) == len(as.Lhs):
				rhs = as.Rhs[i]
			case len(as.Rhs) == 1:
				rhs = as.Rhs[0] // multi-value call: key, err := builder(...)
			}
			lit, isLit := rhs.(*ast.BasicLit)
			if (!isLit || lit.Value != `""`) && !isBuilderCall(rel, rhs) {
				good = false
			}
		}
		return true
	})
	return assigned > 0 && good
}

func isBuilderCall(rel string, e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	switch f := call.Fun.(type) {
	case *ast.Ident:
		_, ok := idempotencyKeyBuilders[rel+":"+f.Name]
		return ok
	case *ast.SelectorExpr:
		// A method of this package's receiver (w.abandonIdempotencyKey), or
		// pkg.Func of a registered package.
		if _, ok := idempotencyKeyBuilders[rel+":"+f.Sel.Name]; ok {
			return true
		}
		if pkg, ok := f.X.(*ast.Ident); ok {
			for k := range idempotencyKeyBuilders {
				dir, name, _ := strings.Cut(k, ":")
				if name == f.Sel.Name && filepath.Base(dir) == pkg.Name {
					return true
				}
			}
		}
	}
	return false
}

func isParam(fn *ast.FuncDecl, name string) bool {
	for _, f := range fn.Type.Params.List {
		for _, n := range f.Names {
			if n.Name == name {
				return true
			}
		}
	}
	return false
}
