// Package vhost serves the app listener: one TLS 1.3 socket, one virtual
// host per hosted app, selected by SNI. Each virtual host answers only the
// three SkillDelivery Connect procedures (POST) and the bundle GET, and
// nothing else: a request with a query string never reaches a handler, so
// no request content ever travels in a URL (contract §3.2, §3.4).
//
// Invariant: which app a request belongs to is fixed by the TLS handshake —
// the SNI, matched exactly against the app's host, with the Host header
// compared against it before any application code runs — and a call token
// verified for one app can never be accepted for another: every Host holds
// its own verifiers, one per configured runtime deployment, each bound to
// that app's issuer and audience.
//
// No log line from this package carries a token, a JWKS URL, a bundle name,
// a query string or any raw request path: the app name, the method, the
// route template, the status, the duration and the request id are all a log
// gets (ADR 0010 §11).
package vhost

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/ratelimit"
	"github.com/laenenai/agent-runtime/apphost/store"
	"github.com/laenenai/agent-runtime/sdk/go/callbacks"
)

// Deps wires the app listener. Store and Blobs are carried for the delivery
// handlers the router dispatches to (Tasks 8 and 9 build their own); the
// router itself reads only the Limiter, the Logger, the clock and the JWKS
// client. A nil Limiter is refused at construction: rate limits are part of
// the app listener's contract (§3.5), and losing one is a fail-open wiring
// bug best caught before the first request.
type Deps struct {
	Store      store.Store
	Blobs      blob.Store
	Limiter    *ratelimit.Limiter
	Logger     *slog.Logger
	Now        func() time.Time
	JWKSClient *http.Client
}

// hostState is one app's slice of the listener: its virtual host, its
// certificate and its two handlers.
type hostState struct {
	host        *Host
	certificate *tls.Certificate
	rpc         http.Handler
	bundle      http.Handler
}

// Router serves every hosted app's virtual host on one listener.
type Router struct {
	logger *slog.Logger
	now    func() time.Time
	hosts  map[string]*hostState // by app host, the value the SNI carries
}

// NewRouter builds one virtual host per app. The rpc and bundle factories
// are called once per host and their handlers are bound to that host, so a
// handler always knows which app it serves. One callbacks.Verifier is built
// per (app, deployment) from the app's pinned JWKS URL — never from a token
// — with the shared JWKS client and clock.
func NewRouter(apps []config.App, d Deps, rpc func(*Host) http.Handler, bundle func(*Host) http.Handler) (*Router, error) {
	if d.Limiter == nil {
		return nil, errors.New("apphost/vhost: the app listener requires a rate limiter")
	}
	if rpc == nil || bundle == nil {
		return nil, errors.New("apphost/vhost: the rpc and bundle handlers are required")
	}
	logger := d.Logger
	if logger == nil {
		logger = slog.Default()
	}
	now := d.Now
	if now == nil {
		now = time.Now
	}

	hosts := make(map[string]*hostState, len(apps))
	for _, app := range apps {
		if _, duplicate := hosts[app.Host]; duplicate {
			return nil, errors.New("apphost/vhost: two apps are hosted under one host")
		}
		certificate, err := tls.LoadX509KeyPair(app.TLSCertFile, app.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("apphost/vhost: load the app's TLS certificate: %w", err)
		}
		host := &Host{App: app, verifiers: make(map[string]*callbacks.Verifier, len(app.Runtimes))}
		for _, runtime := range app.Runtimes {
			verifier, err := callbacks.NewVerifier(callbacks.VerifierConfig{
				Issuer:       app.Issuer,
				DeploymentID: runtime.DeploymentID,
				JWKSURL:      runtime.JWKSURL,
				HTTPClient:   d.JWKSClient,
				Now:          now,
			})
			if err != nil {
				return nil, fmt.Errorf("apphost/vhost: invalid runtime configuration: %w", err)
			}
			host.verifiers[runtime.DeploymentID] = verifier
		}
		hosts[app.Host] = &hostState{
			host: host, certificate: &certificate, rpc: rpc(host), bundle: bundle(host),
		}
	}
	return &Router{logger: logger, now: now, hosts: hosts}, nil
}

// ServeHTTP answers one app-listener request: a fresh request id on every
// answer, the app fixed by the SNI, the Host header compared against it,
// and the transport rules of the route — POST only for the Connect
// procedures, GET only for the bundle download, no query strings on either,
// and 404 for anything else. The handlers authenticate and rate-limit.
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	start := r.now()
	requestID := freshRequestID()
	w.Header().Set("x-request-id", requestID)
	req = req.WithContext(WithRequestID(req.Context(), requestID))

	recorder := &statusRecorder{ResponseWriter: w}
	app, template := r.serve(recorder, req)
	r.logger.Debug("app request",
		"app", app,
		"method", req.Method,
		"route", template,
		"status", recorder.status,
		"duration_ms", r.now().Sub(start).Milliseconds(),
		"request_id", requestID,
	)
}

// serve routes one request and writes its answer, returning the app name
// and route template the log line may carry. Nothing here reads the request
// path outside resolve, and the template is the only form of it logged.
func (r *Router) serve(recorder *statusRecorder, req *http.Request) (app, template string) {
	host := r.hostForSNI(req)
	if host == nil {
		// The TLS configuration already refuses an unknown SNI at the
		// handshake; a request without a resolvable SNI never reaches a
		// handler either.
		WriteJSONError(recorder, http.StatusMisdirectedRequest, "misdirected")
		return "", ""
	}
	app = host.host.App.Name
	if hostname(req.Host) != host.host.App.Host {
		WriteJSONError(recorder, http.StatusMisdirectedRequest, "misdirected")
		return app, ""
	}

	kind, template := resolve(req)
	switch kind {
	case routeRPC:
		if req.Method != http.MethodPost {
			recorder.Header().Set("Allow", http.MethodPost)
			WriteJSONError(recorder, http.StatusMethodNotAllowed, "method_not_allowed")
			return app, template
		}
		if req.URL.RawQuery != "" {
			WriteJSONError(recorder, http.StatusBadRequest, "invalid_argument")
			return app, template
		}
		host.rpc.ServeHTTP(recorder, req)
	case routeBundle:
		if req.Method != http.MethodGet {
			recorder.Header().Set("Allow", http.MethodGet)
			WriteJSONError(recorder, http.StatusMethodNotAllowed, "method_not_allowed")
			return app, template
		}
		if req.URL.RawQuery != "" {
			WriteJSONError(recorder, http.StatusBadRequest, "invalid_argument")
			return app, template
		}
		host.bundle.ServeHTTP(recorder, req)
	default:
		WriteJSONError(recorder, http.StatusNotFound, "not_found")
	}
	return app, template
}

// hostForSNI returns the virtual host the TLS handshake selected. The match
// is exact: no suffix, no wildcard.
func (r *Router) hostForSNI(req *http.Request) *hostState {
	if req.TLS == nil {
		return nil
	}
	return r.hosts[req.TLS.ServerName]
}

// statusRecorder remembers the status an inner handler wrote so the router
// can log it. Header writes pass straight through to the real writer.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

// Unwrap lets http.ResponseController reach connection-level facilities such
// as write deadlines through the request-status recorder.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(body []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(body)
}
