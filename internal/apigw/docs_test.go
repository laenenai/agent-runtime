package apigw_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/reflect/protoreflect"
	"gopkg.in/yaml.v3"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/apigw/docs"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
)

// docsServer mounts a gateway with the API reference enabled and a working
// run-token verifier, so a test can compare the public routes with the
// authenticated ones on one server.
func docsServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(apigw.New(apigw.Config{
		DevAuth: true,
		JWKSURL: testJWKSURL,
		Issuer:  authtest.DefaultIssuer,
		Replay:  authn.NewMemoryReplayCache(),
		Docs:    true,
	}, nil, &fakeSender{runID: "r1"}))
	t.Cleanup(srv.Close)
	return srv
}

// fetched is the status and headers of a response whose body get has read and
// closed.
type fetched struct {
	StatusCode int
	Header     http.Header
}

// get fetches path without any credential and returns the response and body.
func get(t *testing.T, srv *httptest.Server, path string) (fetched, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
	if err != nil {
		t.Fatalf("build GET %s: %v", path, err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read GET %s: %v", path, err)
	}
	return fetched{StatusCode: resp.StatusCode, Header: resp.Header}, body
}

// servedSpec fetches /openapi.yaml and decodes it.
func servedSpec(t *testing.T, srv *httptest.Server) map[string]any {
	t.Helper()
	resp, body := get(t, srv, "/openapi.yaml")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /openapi.yaml: status %d", resp.StatusCode)
	}
	var spec map[string]any
	if err := yaml.Unmarshal(body, &spec); err != nil {
		t.Fatalf("decode /openapi.yaml: %v", err)
	}
	return spec
}

// absoluteURL finds every absolute http(s) URL and its host.
var absoluteURL = regexp.MustCompile(`(?i)\bhttps?://([a-z0-9][a-z0-9.-]*)(:[0-9]+)?[^\s"'` + "`" + `<>)\\]*`)

// licenseComment is a /*! ... */ comment, which bundlers keep for licences.
var licenseComment = regexp.MustCompile(`(?s)/\*!.*?\*/`)

// identifierURLs are URLs Scalar's bundle uses as names, never as network
// addresses: XML namespaces, an HTML doctype system identifier its parser
// compares against, and JSON Schema dialect IDs.
var identifierURLs = []string{
	"http://www.w3.org/2000/svg",
	"http://www.w3.org/1999/xlink",
	"http://www.w3.org/1999/xhtml",
	"http://www.w3.org/1998/Math/MathML",
	"http://www.w3.org/XML/1998/namespace",
	"http://www.w3.org/2000/xmlns/",
	"http://www.w3.org/2001/XMLSchema-instance",
	"http://www.ibm.com/data/dtd/v11/ibmxhtml1-transitional.dtd",
	"http://json-schema.org/draft-",
	"https://json-schema.org/draft/",
}

// offlineHosts are hosts a browser cannot reach off this machine: loopback,
// which Scalar uses as a URL parse base, and RFC 6761's .invalid.
func offlineHost(host string) bool {
	host = strings.ToLower(host)
	return host == "localhost" || host == "127.0.0.1" || strings.HasSuffix(host, ".invalid")
}

// forbiddenHosts must never appear as runtime configuration of the page: the
// Scalar request proxy, which would see every "try it" request and token, and
// the font and script CDNs an on-prem page cannot rely on.
var forbiddenHosts = []string{
	"proxy.scalar.com",
	"api.scalar.com",
	"fonts.googleapis.com",
	"fonts.scalar.com",
	"cdn.jsdelivr.net",
	"unpkg.com",
}

// TestDocsServesScalarOffline proves /docs is a self-contained page: the HTML
// loads Scalar from the gateway itself, points it at the gateway's own spec and
// origin, disables the request proxy, and neither the page nor the script names
// a host a browser would contact.
func TestDocsServesScalarOffline(t *testing.T) {
	t.Parallel()
	srv := docsServer(t)
	origin, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}

	resp, page := get(t, srv, "/docs")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /docs: status %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("GET /docs: Content-Type %q, want text/html", ct)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("GET /docs: X-Content-Type-Options %q, want nosniff", got)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "connect-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("GET /docs: CSP %q lacks %q", csp, want)
		}
	}
	// The one inline allowance is style attributes, which Scalar's Vue sets
	// from computed values and which cannot run code. Scripts, <style>
	// elements and everything else stay 'self' (plus the per-request nonce).
	for _, directive := range strings.Split(csp, ";") {
		directive = strings.TrimSpace(directive)
		if strings.Contains(directive, "unsafe-eval") || strings.Contains(directive, "unsafe-hashes") || strings.Contains(directive, "*") {
			t.Errorf("GET /docs: CSP directive %q allows eval or a wildcard", directive)
		}
		if strings.Contains(directive, "unsafe-inline") && directive != "style-src-attr 'unsafe-inline'" {
			t.Errorf("GET /docs: CSP directive %q allows inline code", directive)
		}
	}
	// The toast stylesheet Scalar injects without the nonce must be allowed by
	// its hash; re-vendoring a different bundle changes it.
	if sonner := sonnerStylesheet(t, srv); !strings.Contains(csp, "'sha256-"+sonner+"'") {
		t.Errorf("GET /docs: CSP %q lacks the hash of the bundle's toast stylesheet (sha256-%s)", csp, sonner)
	}
	nonce := regexp.MustCompile(`'nonce-([A-Za-z0-9+/_=-]+)'`).FindStringSubmatch(csp)
	if nonce == nil || !bytes.Contains(page, []byte(`<meta property="csp-nonce" content="`+nonce[1]+`">`)) {
		t.Errorf("GET /docs: the CSP style nonce is not handed to Scalar in a csp-nonce meta tag")
	}

	text := string(page)
	for _, host := range forbiddenHosts {
		if strings.Contains(text, host) {
			t.Errorf("GET /docs: the page names %s", host)
		}
	}
	for _, m := range absoluteURL.FindAllStringSubmatch(text, -1) {
		if !strings.EqualFold(m[1]+m[2], origin.Host) {
			t.Errorf("GET /docs: the page references %s, which is not this origin", m[0])
		}
	}
	if regexp.MustCompile(`(?i)(src|href)\s*=\s*"//`).MatchString(text) {
		t.Errorf("GET /docs: the page loads a protocol-relative URL")
	}
	if !strings.Contains(text, `<script src="/docs/scalar.js"></script>`) {
		t.Errorf("GET /docs: the page does not load /docs/scalar.js")
	}
	for _, m := range regexp.MustCompile(`(?is)<script([^>]*)>(.*?)</script>`).FindAllStringSubmatch(text, -1) {
		if strings.TrimSpace(m[2]) != "" {
			t.Errorf("GET /docs: the page carries an inline script")
		}
		if src := regexp.MustCompile(`src="([^"]*)"`).FindStringSubmatch(m[1]); src != nil && src[1] != "/docs/scalar.js" {
			t.Errorf("GET /docs: the page loads script %s", src[1])
		}
	}

	attr := regexp.MustCompile(`data-configuration="([^"]*)"`).FindStringSubmatch(text)
	if attr == nil {
		t.Fatalf("GET /docs: no data-configuration on the Scalar element")
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(html.UnescapeString(attr[1])), &cfg); err != nil {
		t.Fatalf("GET /docs: decode Scalar configuration: %v", err)
	}
	if proxy, ok := cfg["proxyUrl"]; !ok || proxy != "" {
		t.Errorf("Scalar proxyUrl = %v (set %v), want an explicit empty string", proxy, ok)
	}
	if cfg["withDefaultFonts"] != false {
		t.Errorf("Scalar withDefaultFonts = %v, want false", cfg["withDefaultFonts"])
	}
	if cfg["telemetry"] != false {
		t.Errorf("Scalar telemetry = %v, want false", cfg["telemetry"])
	}
	if cfg["url"] != "/openapi.yaml" {
		t.Errorf("Scalar url = %v, want /openapi.yaml", cfg["url"])
	}
	servers, _ := cfg["servers"].([]any)
	if len(servers) != 1 {
		t.Fatalf("Scalar servers = %v, want exactly the request's origin", cfg["servers"])
	}
	if first, _ := servers[0].(map[string]any); first["url"] != srv.URL {
		t.Errorf("Scalar server = %v, want %s", servers[0], srv.URL)
	}
	auth, _ := cfg["authentication"].(map[string]any)
	if auth["preferredSecurityScheme"] != "runToken" {
		t.Errorf("Scalar authentication = %v, want the runToken bearer scheme preferred", cfg["authentication"])
	}

	resp, script := get(t, srv, "/docs/scalar.js")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /docs/scalar.js: status %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/javascript") {
		t.Errorf("GET /docs/scalar.js: Content-Type %q, want text/javascript", ct)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("GET /docs/scalar.js: X-Content-Type-Options %q, want nosniff", got)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "max-age=") {
		t.Errorf("GET /docs/scalar.js: Cache-Control %q, want a max-age", cc)
	}
	if resp.Header.Get("ETag") == "" {
		t.Errorf("GET /docs/scalar.js: no ETag")
	}
	if !bytes.Contains(script, []byte("window.Scalar=")) {
		t.Fatalf("GET /docs/scalar.js: not the Scalar standalone bundle")
	}
	for _, host := range forbiddenHosts {
		if bytes.Contains(script, []byte(host)) {
			t.Errorf("GET /docs/scalar.js: the script names %s", host)
		}
	}
	if bytes.Contains(script, []byte("sourceMappingURL")) {
		t.Errorf("GET /docs/scalar.js: the script points at a source map that is not served")
	}
	code := licenseComment.ReplaceAllString(string(script), "")
	seen := map[string]bool{}
	for _, m := range absoluteURL.FindAllStringSubmatch(code, -1) {
		if offlineHost(m[1]) || isIdentifierURL(m[0]) || seen[m[0]] {
			continue
		}
		seen[m[0]] = true
		t.Errorf("GET /docs/scalar.js: the script references %s", m[0])
	}
}

// sonnerStylesheet returns the base64 SHA-256 of the stylesheet the bundle's
// toast library appends as a text node without a nonce.
func sonnerStylesheet(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	_, script := get(t, srv, "/docs/scalar.js")
	const marker = "document.createTextNode(`html[dir='ltr'],"
	start := bytes.Index(script, []byte(marker))
	if start < 0 {
		t.Fatalf("GET /docs/scalar.js: the toast stylesheet is not where Scalar 1.86.1 puts it")
	}
	start += len("document.createTextNode(`")
	end := bytes.IndexByte(script[start:], '`')
	if end < 0 {
		t.Fatalf("GET /docs/scalar.js: the toast stylesheet is not terminated")
	}
	sum := sha256.Sum256(script[start : start+end])
	return base64.StdEncoding.EncodeToString(sum[:])
}

func isIdentifierURL(u string) bool {
	for _, prefix := range identifierURLs {
		if strings.HasPrefix(u, prefix) {
			return true
		}
	}
	return false
}

// TestOpenAPICoversEveryRPC proves the served spec documents every method of
// the compiled API, marks the streaming ones the way the generator does
// (Connect streaming content types only), and declares the bearer run token.
func TestOpenAPICoversEveryRPC(t *testing.T) {
	t.Parallel()
	srv := docsServer(t)
	spec := servedSpec(t, srv)

	if v, _ := spec["openapi"].(string); !strings.HasPrefix(v, "3.1") {
		t.Errorf("openapi = %v, want 3.1.x", spec["openapi"])
	}
	info, _ := spec["info"].(map[string]any)
	if info["title"] != "Agent Runtime API" || info["version"] != "v1" {
		t.Errorf("info = title %v, version %v; want Agent Runtime API, v1", info["title"], info["version"])
	}

	paths, _ := spec["paths"].(map[string]any)
	want := map[string]bool{
		"laenenai.agentruntime.v1.ThreadService":         true,
		"laenenai.agentruntime.v1.RunService":            true,
		"laenenai.agentruntime.v1.ControlService":        true,
		"laenenai.agentruntime.threads.v1.ThreadService": true,
	}
	files := []protoreflect.FileDescriptor{
		v1.File_laenenai_agentruntime_v1_runtime_proto,
		threadsv1.File_laenenai_agentruntime_threads_v1_threads_proto,
	}
	methods := 0
	for _, file := range files {
		services := file.Services()
		for i := 0; i < services.Len(); i++ {
			svc := services.Get(i)
			delete(want, string(svc.FullName()))
			for j := 0; j < svc.Methods().Len(); j++ {
				methods++
				checkOperation(t, paths, svc, svc.Methods().Get(j))
			}
		}
	}
	if len(want) > 0 {
		t.Errorf("the compiled descriptors lack services %v", want)
	}
	if len(paths) != methods {
		t.Errorf("spec has %d paths, the API has %d methods", len(paths), methods)
	}

	components, _ := spec["components"].(map[string]any)
	schemes, _ := components["securitySchemes"].(map[string]any)
	scheme, _ := schemes["runToken"].(map[string]any)
	if scheme["type"] != "http" || !strings.EqualFold(stringOf(scheme["scheme"]), "bearer") || scheme["bearerFormat"] != "JWT" {
		t.Errorf("securitySchemes.runToken = %v, want an http bearer JWT scheme", scheme)
	}
	security, _ := spec["security"].([]any)
	if len(security) != 1 {
		t.Fatalf("security = %v, want the run token applied to every operation", spec["security"])
	}
	if req, _ := security[0].(map[string]any); req == nil || req["runToken"] == nil {
		t.Errorf("security = %v, want runToken", spec["security"])
	}

	// /openapi.json is the same document.
	resp, body := get(t, srv, "/openapi.json")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /openapi.json: status %d", resp.StatusCode)
	}
	var fromJSON any
	if err := json.Unmarshal(body, &fromJSON); err != nil {
		t.Fatalf("decode /openapi.json: %v", err)
	}
	viaJSON, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("re-encode the YAML spec: %v", err)
	}
	var fromYAML any
	if err := json.Unmarshal(viaJSON, &fromYAML); err != nil {
		t.Fatalf("decode the re-encoded YAML spec: %v", err)
	}
	if !reflect.DeepEqual(fromJSON, fromYAML) {
		t.Errorf("/openapi.json and /openapi.yaml differ")
	}
}

// checkOperation asserts one method's path, and its streaming marker: the
// generator gives a streaming method only application/connect+json bodies and
// a unary one application/json.
func checkOperation(t *testing.T, paths map[string]any, svc protoreflect.ServiceDescriptor, m protoreflect.MethodDescriptor) {
	t.Helper()
	p := "/" + string(svc.FullName()) + "/" + string(m.Name())
	item, _ := paths[p].(map[string]any)
	op, _ := item["post"].(map[string]any)
	if op == nil {
		t.Errorf("spec has no POST %s", p)
		return
	}
	if desc, _ := op["description"].(string); !strings.HasPrefix(desc, string(m.Name())+" ") {
		t.Errorf("%s: description %q is not the proto comment", p, desc)
	}
	body, _ := op["requestBody"].(map[string]any)
	content, _ := body["content"].(map[string]any)
	_, unary := content["application/json"]
	_, streaming := content["application/connect+json"]
	if m.IsStreamingServer() || m.IsStreamingClient() {
		if !streaming || unary {
			t.Errorf("%s: streaming method is not marked streaming (content types %v)", p, keys(content))
		}
		return
	}
	if !unary || streaming {
		t.Errorf("%s: unary method has content types %v", p, keys(content))
	}
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func stringOf(v any) string {
	s, _ := v.(string)
	return s
}

// The three audience tags every operation must carry, in display order.
const (
	tagAppProtocol = "App protocol"
	tagDeployment  = "Deployment"
	tagLegacy      = "Legacy (removed in R3)"
)

// legacyDescriptionSuffix marks an operation whose run-token path goes away in
// R3 (one protocol design §5).
const legacyDescriptionSuffix = "Removed in R3 (one protocol); use "

// TestSpecCoversEveryRoute proves the served spec documents every Connect
// procedure the gateway mounts, that every operation carries exactly one
// audience tag in the fixed order, that every legacy operation is deprecated
// with its replacement named, and that the spec lists no unserved route.
func TestSpecCoversEveryRoute(t *testing.T) {
	t.Parallel()
	srv := docsServer(t)
	spec := servedSpec(t, srv)

	wantTags := []string{tagAppProtocol, tagDeployment, tagLegacy}
	topTags, _ := spec["tags"].([]any)
	if len(topTags) != len(wantTags) {
		t.Fatalf("spec tags = %v, want %v", spec["tags"], wantTags)
	}
	for i, want := range wantTags {
		entry, _ := topTags[i].(map[string]any)
		if entry["name"] != want {
			t.Errorf("spec tags[%d] = %v, want %q", i, entry["name"], want)
		}
	}

	paths, _ := spec["paths"].(map[string]any)
	served := servedProcedurePaths()
	for path := range served {
		item, _ := paths[path].(map[string]any)
		op, _ := item["post"].(map[string]any)
		if op == nil {
			t.Errorf("spec has no POST %s", path)
			continue
		}
		tags, _ := op["tags"].([]any)
		if len(tags) != 1 || !isOneOf(stringOf(tags[0]), wantTags) {
			t.Errorf("%s: tags = %v, want exactly one of %v", path, op["tags"], wantTags)
			continue
		}
		if stringOf(tags[0]) == tagLegacy {
			if deprecated, _ := op["deprecated"].(bool); !deprecated {
				t.Errorf("%s: legacy operation is not deprecated", path)
			}
			desc, _ := op["description"].(string)
			if !strings.Contains(desc, legacyDescriptionSuffix) {
				t.Errorf("%s: legacy description %q lacks %q", path, desc, legacyDescriptionSuffix)
			}
		} else if deprecated, _ := op["deprecated"].(bool); deprecated {
			t.Errorf("%s: non-legacy operation is deprecated", path)
		}
		if path == "/laenenai.agentruntime.threads.v1.ThreadService/SendMessage" && stringOf(tags[0]) != tagAppProtocol {
			t.Errorf("%s: tag = %q, want %q (the app-send path)", path, tags[0], tagAppProtocol)
		}
		if path == "/laenenai.agentruntime.v1.ThreadService/SendMessage" && stringOf(tags[0]) != tagLegacy {
			t.Errorf("%s: tag = %q, want %q (apps moved to threads.v1)", path, tags[0], tagLegacy)
		}
	}
	for path := range paths {
		if !served[path] {
			t.Errorf("spec lists %s, which is not a served Connect procedure", path)
		}
	}
	sendItem, _ := paths["/laenenai.agentruntime.v1.ThreadService/SendMessage"].(map[string]any)
	sendOp, _ := sendItem["post"].(map[string]any)
	if desc, _ := sendOp["description"].(string); !strings.Contains(desc,
		"use laenenai.agentruntime.threads.v1.ThreadService/SendMessage") {
		t.Errorf("v1 SendMessage description %q does not point apps to threads.v1", desc)
	}

	// Every route the spec lists, and every procedure the descriptors know,
	// must reach the gateway's mux (not a 404).
	probe := map[string]bool{}
	for path := range served {
		probe[path] = true
	}
	for path := range paths {
		probe[path] = true
	}
	for path := range probe {
		if status := postStatus(t, srv, path); status == http.StatusNotFound {
			t.Errorf("POST %s: status 404, want the gateway's Connect handler", path)
		}
	}
}

// servedProcedurePaths derives the procedure paths from the descriptors of the
// packages the gateway serves.
func servedProcedurePaths() map[string]bool {
	out := map[string]bool{}
	for _, file := range []protoreflect.FileDescriptor{
		v1.File_laenenai_agentruntime_v1_runtime_proto,
		threadsv1.File_laenenai_agentruntime_threads_v1_threads_proto,
	} {
		services := file.Services()
		for i := 0; i < services.Len(); i++ {
			svc := services.Get(i)
			for j := 0; j < svc.Methods().Len(); j++ {
				out["/"+string(svc.FullName())+"/"+string(svc.Methods().Get(j).Name())] = true
			}
		}
	}
	return out
}

func isOneOf(v string, allowed []string) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

// postStatus sends an unauthenticated Connect JSON POST and returns the HTTP
// status. A mounted procedure answers an auth or validation error; an unmounted
// one answers 404.
func postStatus(t *testing.T, srv *httptest.Server, path string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+path, strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("build POST %s: %v", path, err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// TestOpenAPIIncludesGuide proves the integration guide is the spec's
// info.description: every heading of docs/api/guide.md is in the served spec.
func TestOpenAPIIncludesGuide(t *testing.T) {
	t.Parallel()
	guide, err := os.ReadFile("../../docs/api/guide.md")
	if err != nil {
		t.Fatalf("read the guide: %v", err)
	}
	headings := markdownHeadings(guide)
	if len(headings) < 5 {
		t.Fatalf("the guide has %d headings, want its sections", len(headings))
	}

	srv := docsServer(t)
	spec := servedSpec(t, srv)
	info, _ := spec["info"].(map[string]any)
	desc, _ := info["description"].(string)
	for _, h := range headings {
		if !strings.Contains(desc, h) {
			t.Errorf("info.description lacks the guide heading %q", h)
		}
	}
}

// markdownHeadings returns the ATX headings outside fenced code blocks.
func markdownHeadings(doc []byte) []string {
	var out []string
	fenced := false
	sc := bufio.NewScanner(bytes.NewReader(doc))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "```") {
			fenced = !fenced
			continue
		}
		if !fenced && strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

// TestDocsPublicButAPIStillAuthenticated proves the reference needs no run
// token while every RPC on the same server still does.
func TestDocsPublicButAPIStillAuthenticated(t *testing.T) {
	t.Parallel()
	srv := docsServer(t)

	for _, path := range []string{"/docs", "/docs/scalar.js", "/docs/img/overview.svg", "/openapi.yaml", "/openapi.json"} {
		if resp, _ := get(t, srv, path); resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s without a token: status %d, want 200", path, resp.StatusCode)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	threads := agentruntimev1connect.NewThreadServiceClient(srv.Client(), srv.URL)
	_, err := threads.ListModels(ctx, connect.NewRequest(&v1.ListModelsRequest{}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("ListModels without a token: %v, want Unauthenticated", err)
	}
	_, err = threads.ListModels(ctx, withDev(t, connect.NewRequest(&v1.ListModelsRequest{}), "t1"))
	if err != nil {
		t.Errorf("ListModels with a token: %v", err)
	}

	// A plain Connect JSON POST, the way the guide and "try it" send it.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		srv.URL+"/laenenai.agentruntime.v1.ThreadService/ListModels", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("build the JSON request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST ListModels: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("POST ListModels without a token: status %d, want 401", resp.StatusCode)
	}
}

// TestDocsServesDiagrams proves an embedded SVG is served at /docs/img/<name>.svg
// with a locked-down CSP, and that names outside the allowed shape are 404.
func TestDocsServesDiagrams(t *testing.T) {
	t.Parallel()
	srv := docsServer(t)

	resp, body := get(t, srv, "/docs/img/overview.svg")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /docs/img/overview.svg: status %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "image/svg+xml" {
		t.Errorf("GET /docs/img/overview.svg: Content-Type %q, want image/svg+xml", ct)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("GET /docs/img/overview.svg: X-Content-Type-Options %q, want nosniff", got)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); csp != "default-src 'none'; style-src 'unsafe-inline'" {
		t.Errorf("GET /docs/img/overview.svg: CSP %q, want default-src 'none'; style-src 'unsafe-inline'", csp)
	}
	if !bytes.Contains(body, []byte("<svg")) {
		t.Errorf("GET /docs/img/overview.svg: body is not an SVG")
	}

	for _, path := range []string{
		"/docs/img/../x.svg",
		"/docs/img/x.png",
		"/docs/img/missing.svg",
	} {
		if resp, _ := get(t, srv, path); resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: status %d, want 404", path, resp.StatusCode)
		}
	}
}

// TestEmbeddedSVGsAreSafe proves no embedded diagram can run script or load an
// external resource: no <script>, no on* event attribute, and every href only
// a local #fragment.
func TestEmbeddedSVGsAreSafe(t *testing.T) {
	t.Parallel()
	entries, err := docs.Images.ReadDir("img")
	if err != nil {
		t.Fatalf("read embedded img dir: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("no embedded SVG diagrams")
	}
	scriptTag := regexp.MustCompile(`(?i)<\s*script\b`)
	eventAttr := regexp.MustCompile(`(?i)\bon[a-z]+\s*=`)
	hrefAttr := regexp.MustCompile(`(?i)(?:xlink:)?href\s*=\s*["']([^"']*)["']`)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".svg") {
			t.Errorf("embedded img entry %q is not an SVG file", entry.Name())
			continue
		}
		raw, err := docs.Images.ReadFile("img/" + entry.Name())
		if err != nil {
			t.Fatalf("read embedded %s: %v", entry.Name(), err)
		}
		text := string(raw)
		if scriptTag.MatchString(text) {
			t.Errorf("%s contains a <script> tag", entry.Name())
		}
		if eventAttr.MatchString(text) {
			t.Errorf("%s contains an on* event attribute", entry.Name())
		}
		for _, m := range hrefAttr.FindAllStringSubmatch(text, -1) {
			if !strings.HasPrefix(strings.TrimSpace(m[1]), "#") {
				t.Errorf("%s has non-fragment href %q", entry.Name(), m[1])
			}
		}
	}
}

// TestDocsDisabledByConfig proves a gateway built without Docs has none of the
// routes, and keeps its API.
func TestDocsDisabledByConfig(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(apigw.New(apigw.Config{}, nil, &fakeSender{}))
	t.Cleanup(srv.Close)
	for _, path := range []string{"/docs", "/docs/scalar.js", "/docs/img/overview.svg", "/openapi.yaml", "/openapi.json"} {
		if resp, _ := get(t, srv, path); resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s with docs disabled: status %d, want 404", path, resp.StatusCode)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := agentruntimev1connect.NewThreadServiceClient(srv.Client(), srv.URL).
		ListModels(ctx, connect.NewRequest(&v1.ListModelsRequest{}))
	var cerr *connect.Error
	if !errors.As(err, &cerr) || cerr.Code() != connect.CodeUnauthenticated {
		t.Errorf("ListModels with docs disabled: %v, want the API still mounted and refusing", err)
	}
}
