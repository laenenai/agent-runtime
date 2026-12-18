package apigw

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/laenenai/agent-runtime/internal/apigw/docs"
)

// The API reference is public: it describes the API and holds no data. Its
// routes are registered on the gateway's mux directly, never through the
// Connect handlers, so the run-token interceptor neither guards them nor is
// bypassed by them.
//
// The page is built for an on-prem gateway with no internet access: Scalar is
// served from the gateway, the spec is the gateway's own, "try it" requests go
// straight to the gateway (Scalar's request proxy is switched off), and the CSP
// lets the page reach nothing but its own origin.

const (
	docsPath     = "/docs"
	scalarPath   = "/docs/scalar.js"
	diagramPath  = "/docs/img/"
	specYAMLPath = "/openapi.yaml"
	specJSONPath = "/openapi.json"
)

// svgName is the only diagram name shape served from /docs/img/. It keeps the
// path a single lowercase segment and rejects every other extension.
var svgName = regexp.MustCompile(`^[a-z0-9-]{1,64}\.svg$`)

// diagramCSP locks a diagram down to its own inline styles: an SVG may style
// itself but can never load or run anything else.
const diagramCSP = "default-src 'none'; style-src 'unsafe-inline'"

// docsCSP is the /docs policy. Scripts come only from the gateway; there is no
// inline script, because Scalar reads its configuration from a data
// attribute. <style> elements need the per-request nonce, which Scalar reads
// from the csp-nonce meta tag for its main stylesheet, or one of two hashes:
// Scalar adds two fixed stylesheets without the nonce, the toast library's
// (sonnerStyleHash) and the default theme's (themeStyleHash). Both are fixed
// for the vendored version and this page's configuration; see
// internal/apigw/docs/README.md for re-deriving them after an upgrade. Style
// *attributes* are the one inline allowance: Vue sets them from computed
// values, which no fixed hash list can cover, and an attribute can style but
// never run code.
const docsCSP = "default-src 'none'; " +
	"script-src 'self'; " +
	"style-src 'self' 'nonce-%s' '" + sonnerStyleHash + "' '" + themeStyleHash + "'; " +
	"style-src-attr 'unsafe-inline'; " +
	"img-src 'self' data:; " +
	"font-src 'self' data:; " +
	"connect-src 'self'; " +
	"base-uri 'none'; " +
	"form-action 'none'; " +
	"frame-ancestors 'none'"

// The two stylesheets Scalar 1.86.1 injects without the nonce.
const (
	sonnerStyleHash = "sha256-fhRMqRbEneVlPrDtgnslzCnSX3MCOabPri2InTPaUQk="
	themeStyleHash  = "sha256-UJ/OXwmK0FRaUNx6TP7A2UmJa/yW+fshl/tMF+bkz/I="
)

var docsPage = template.Must(template.New("docs").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta property="csp-nonce" content="{{.Nonce}}">
<title>Agent Runtime API</title>
</head>
<body>
<script id="api-reference" data-url="` + specYAMLPath + `" data-configuration="{{.Config}}"></script>
<script src="` + scalarPath + `"></script>
</body>
</html>
`))

// scalarConfig is Scalar's configuration for this page. ProxyURL is present
// and empty on purpose: an absent proxyUrl makes Scalar route "try it" through
// its hosted proxy, which would see every request and token.
type scalarConfig struct {
	URL              string            `json:"url"`
	ProxyURL         string            `json:"proxyUrl"`
	WithDefaultFonts bool              `json:"withDefaultFonts"`
	Telemetry        bool              `json:"telemetry"`
	HideClientButton bool              `json:"hideClientButton"`
	ShowDevTools     string            `json:"showDeveloperTools"`
	Agent            scalarAgent       `json:"agent"`
	ExternalURLs     map[string]string `json:"externalUrls"`
	Servers          []scalarServer    `json:"servers"`
	Authentication   scalarAuth        `json:"authentication"`
}

type scalarAgent struct {
	Disabled bool `json:"disabled"`
}

type scalarServer struct {
	URL         string `json:"url"`
	Description string `json:"description"`
}

type scalarAuth struct {
	PreferredSecurityScheme string `json:"preferredSecurityScheme"`
}

// hostPattern is what a Host header may look like to be echoed into the page:
// a DNS name, IPv4 or bracketed IPv6 address, and an optional port.
var hostPattern = regexp.MustCompile(`^(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$`)

// requestOrigin is the origin the browser reached this gateway on, which is
// where "try it" requests should go. A TLS-terminating proxy in front of the
// gateway says so with X-Forwarded-Proto. A Host that is not a plain host is
// replaced by "/": Scalar then uses the page's own origin.
func requestOrigin(r *http.Request) string {
	if !hostPattern.MatchString(r.Host) {
		return "/"
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	switch r.Header.Get("X-Forwarded-Proto") {
	case "https":
		scheme = "https"
	case "http":
		scheme = "http"
	}
	return scheme + "://" + r.Host
}

// registerDocs mounts the API reference on mux.
func registerDocs(mux *http.ServeMux) {
	scalarETag := etagOf(docs.ScalarJS)
	yamlETag := etagOf(docs.OpenAPIYAML)
	jsonETag := etagOf(docs.OpenAPIJSON)

	mux.HandleFunc("GET "+docsPath, serveDocsPage)
	mux.HandleFunc("GET "+docsPath+"/{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, docsPath, http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET "+scalarPath, func(w http.ResponseWriter, r *http.Request) {
		// The URL is not versioned, so the bundle is cached for a day and
		// revalidated by its ETag after an upgrade.
		serveStatic(w, r, "text/javascript; charset=utf-8", "public, max-age=86400", scalarETag, docs.ScalarJS)
	})
	mux.HandleFunc("GET "+specYAMLPath, func(w http.ResponseWriter, r *http.Request) {
		serveStatic(w, r, "application/yaml; charset=utf-8", "no-cache", yamlETag, docs.OpenAPIYAML)
	})
	mux.HandleFunc("GET "+specJSONPath, func(w http.ResponseWriter, r *http.Request) {
		serveStatic(w, r, "application/json", "no-cache", jsonETag, docs.OpenAPIJSON)
	})
	mux.HandleFunc("GET "+diagramPath+"{file}", serveDiagram)
}

// serveDiagram serves one embedded SVG diagram. Names outside svgName, and
// names that are not embedded, are 404: a missing and a refused name look the
// same.
func serveDiagram(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	if !svgName.MatchString(name) {
		http.NotFound(w, r)
		return
	}
	body, err := docs.Images.ReadFile("img/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "image/svg+xml")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", diagramCSP)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
}

// serveDocsPage renders the Scalar page with a fresh style nonce.
func serveDocsPage(w http.ResponseWriter, r *http.Request) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		http.Error(w, "cannot render the API reference", http.StatusInternalServerError)
		return
	}
	nonce := base64.RawURLEncoding.EncodeToString(raw[:])
	cfg, err := json.Marshal(scalarConfig{
		URL:              specYAMLPath,
		ProxyURL:         "",
		WithDefaultFonts: false,
		Telemetry:        false,
		HideClientButton: true,
		ShowDevTools:     "never",
		Agent:            scalarAgent{Disabled: true},
		ExternalURLs: map[string]string{
			"dashboardUrl": "",
			"registryUrl":  "",
			"proxyUrl":     "",
			"apiBaseUrl":   "",
		},
		Servers:        []scalarServer{{URL: requestOrigin(r), Description: "This gateway"}},
		Authentication: scalarAuth{PreferredSecurityScheme: "runToken"},
	})
	if err != nil {
		http.Error(w, "cannot render the API reference", http.StatusInternalServerError)
		return
	}
	var page bytes.Buffer
	if err := docsPage.Execute(&page, struct {
		Nonce  string
		Config string
	}{Nonce: nonce, Config: string(cfg)}); err != nil {
		slog.Warn("apigw: render the API reference", "error", err)
		http.Error(w, "cannot render the API reference", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", fmt.Sprintf(docsCSP, nonce))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	_, _ = w.Write(page.Bytes())
}

// serveStatic serves one embedded file with its validator, so a browser
// revalidates rather than downloads it again.
func serveStatic(w http.ResponseWriter, r *http.Request, contentType, cacheControl, etag string, body []byte) {
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", cacheControl)
	h.Set("ETag", etag)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
}

func etagOf(b []byte) string {
	sum := sha256.Sum256(b)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}
