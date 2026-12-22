package apigw_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	threadsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1/v1connect"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// The E-6 legacy-removal proofs. The run token this suite mints is the exact
// shape cmd/devissuer used to mint at POST /token (EdDSA, the shared test
// issuer): after E-6 no verifier exists for it, so every endpoint must answer
// one fixed unauthenticated — never a permission decision, and never a served
// call.

const (
	legacyRemovedDeployment = "agent-runtime:removed"
	legacyRemovedAppIssuer  = "https://app-removed.example"
)

// legacyRemovedWorld is one gateway that trusts one pinned app and one pinned
// operator, plus clients for every remaining service. Every issuer and
// operator is pinned: a caller without the pinned certificate is nobody on
// the certificate paths, which is what a run token must be there too.
type legacyRemovedWorld struct {
	srv    *httptest.Server
	sender *fakeSender
	runs   agentruntimev1connect.RunServiceClient
	ctrl   agentruntimev1connect.ControlServiceClient
	app    threadsv1connect.ThreadServiceClient
	js     jetstream.JetStream
}

// startLegacyRemovedWorld mounts the gateway the refusal proofs call.
func startLegacyRemovedWorld(t *testing.T) *legacyRemovedWorld {
	t.Helper()
	_, js := testenv.NATS(t)
	app := appfake.Start(t, appfake.Options{
		Iss:          legacyRemovedAppIssuer,
		DeploymentID: legacyRemovedDeployment,
	})
	appCert := approvalClientCert(t, "removed-app-client")
	doc := fmt.Sprintf("deployment_id: %s\nissuers:\n  - name: removed-app\n    iss: %s\n    jwks_url: %s\n    client_cert_sha256: %q\n    dev: true\n",
		legacyRemovedDeployment, legacyRemovedAppIssuer, app.JWKSURL(), approvalCertPin(appCert))
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuers: %v", err)
	}
	reg, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("load issuers: %v", err)
	}
	pinned := approvalClientCert(t, "removed-operator")
	sender := &fakeSender{runID: "r1"}
	srv := httptest.NewServer(apigw.New(apigw.Config{
		App:          reg,
		DeploymentID: legacyRemovedDeployment,
		Replay:       authn.NewMemoryReplayCache(),
		Keys:         testenv.Keys(t),
		Operators: []apigw.Operator{{
			Name:             "pinned-only",
			ClientCertSHA256: approvalCertPin(pinned),
			PlatformAdmin:    true,
		}},
	}, js, sender))
	t.Cleanup(srv.Close)
	hc := srv.Client()
	return &legacyRemovedWorld{
		srv:    srv,
		sender: sender,
		runs:   agentruntimev1connect.NewRunServiceClient(hc, srv.URL),
		ctrl:   agentruntimev1connect.NewControlServiceClient(hc, srv.URL),
		app:    threadsv1connect.NewThreadServiceClient(hc, srv.URL),
		js:     js,
	}
}

// legacyRunToken mints one legacy-shaped run token, the shape devissuer's
// removed POST /token produced: the same claims a conversation sent. The
// gateway must have no use for it.
func legacyRunToken(t *testing.T) string {
	t.Helper()
	return mintToken(t, authn.RunClaims{
		Subject: "u1",
		Tenant:  "t1",
		Space:   "sp1",
		Thread:  "s1",
		Label:   "internal",
		Roles:   []string{"member"},
	}, authtest.Options{})
}

// legacyBearer attaches a legacy run token to one request.
func legacyBearer[T any](req *connect.Request[T], raw string) *connect.Request[T] {
	req.Header().Set("Authorization", "Bearer "+raw)
	return req
}

// TestLegacyRunTokenRefused proves a legacy run token is nobody on every
// remaining endpoint: each call answers one fixed unauthenticated, no switch
// is written, and no run is started or cancelled through it (Review Focus 2,
// RM-3).
func TestLegacyRunTokenRefused(t *testing.T) {
	t.Parallel()
	w := startLegacyRemovedWorld(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// A run the token's tenant owns, so a CancelRun that trusted the token
	// would reach the workflow and succeed.
	publishAll(t, events.NewPublisher(w.js), "t1", "r1", events.RunStarted)

	raw := legacyRunToken(t)

	check := func(name string, err error) {
		t.Helper()
		if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
			t.Errorf("%s: code = %v, want Unauthenticated (err: %v)", name, connect.CodeOf(err), err)
		}
	}

	// RunService: the watch token, the signed approval and the client
	// certificate are the only credentials; a run token is none of them.
	_, err := drainStream(w.runs.WatchRun(ctx, legacyBearer(connect.NewRequest(&v1.WatchRunRequest{
		RunId: "r1",
	}), raw)))
	check("WatchRun", err)

	_, err = w.runs.CancelRun(ctx, legacyBearer(connect.NewRequest(&v1.CancelRunRequest{
		RunId: "r1",
	}), raw))
	check("CancelRun", err)

	_, err = w.runs.Approve(ctx, legacyBearer(connect.NewRequest(&v1.ApproveRequest{
		RunId: "r1", ApprovalId: "aw1", Approved: true,
	}), raw))
	check("Approve", err)

	_, err = w.runs.GetRunStatus(ctx, legacyBearer(connect.NewRequest(&v1.GetRunStatusRequest{
		Tenant: "t1", RunId: "r1",
	}), raw))
	check("GetRunStatus", err)

	// GetArtifact, on its RunService home: the raw POST checks the HTTP
	// status and the end-stream frame's code. The route must exist and its
	// handler must refuse the run token — never the mux's 404 of a route
	// that is not there, and never a served stream.
	status, code := postBearerStream(t, w.srv, "/laenenai.agentruntime.v1.RunService/GetArtifact", raw)
	if status != http.StatusOK || code != connect.CodeUnauthenticated.String() {
		t.Errorf("GetArtifact: status = %d, code = %q, want 200 with %q in the end-stream frame",
			status, code, connect.CodeUnauthenticated)
	}

	// ControlService: no caller path remains that a bearer could satisfy,
	// and the roles a token claims never came from a header anyway.
	_, err = w.ctrl.Stop(ctx, legacyBearer(connect.NewRequest(&v1.StopRequest{
		Kind: "tool", Name: "python", Reason: "legacy run token",
	}), raw))
	check("ControlService/Stop", err)

	_, err = w.ctrl.Resume(ctx, legacyBearer(connect.NewRequest(&v1.ResumeRequest{
		Kind: "tool", Name: "python",
	}), raw))
	check("ControlService/Resume", err)

	_, err = w.ctrl.List(ctx, legacyBearer(connect.NewRequest(&v1.ListRequest{}), raw))
	check("ControlService/List", err)

	_, err = w.ctrl.ApplyAppControl(ctx, legacyBearer(connect.NewRequest(&v1.ApplyAppControlRequest{
		Command: raw,
	}), raw))
	check("ControlService/ApplyAppControl", err)

	// The header the old development path trusted never grants anything
	// either: a run token with X-Role is refused like every other
	// roleless call (RM-3's header condition).
	roleless := legacyBearer(connect.NewRequest(&v1.StopRequest{
		Kind: "tool", Name: "python", Reason: "X-Role must not authenticate",
	}), legacyRunToken(t))
	roleless.Header().Set("X-Role", "platform_admin")
	_, err = w.ctrl.Stop(ctx, roleless)
	check("ControlService/Stop with X-Role", err)

	// The app protocol: a run token is neither a settings document nor a
	// message token, and never a client certificate.
	_, err = w.app.CreateThread(ctx, legacyBearer(connect.NewRequest(&threadsv1.CreateThreadRequest{
		Settings: raw,
	}), raw))
	check("ThreadService/CreateThread", err)

	_, err = w.app.UpdateThreadSettings(ctx, legacyBearer(connect.NewRequest(&threadsv1.UpdateThreadSettingsRequest{
		Settings: raw,
	}), raw))
	check("ThreadService/UpdateThreadSettings", err)

	_, err = w.app.SendMessage(ctx, legacyBearer(connect.NewRequest(&threadsv1.SendMessageRequest{
		ThreadId: "s1",
		Messages: []*v1.Message{{Id: "m1", Role: "user", Content: "hi"}},
	}), raw))
	check("ThreadService/SendMessage", err)

	_, err = w.app.ListModels(ctx, legacyBearer(connect.NewRequest(&threadsv1.ListModelsRequest{}), raw))
	check("ThreadService/ListModels", err)

	// The shred stubs are left out: they answer unimplemented before any
	// credential is read, so no authentication surface exists to probe.

	// ops.v1.SwitchService: only the pinned operator certificate identifies
	// a caller; the bearer changes nothing about a peer without one.
	opsReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		w.srv.URL+"/laenenai.agentruntime.ops.v1.SwitchService/Stop", strings.NewReader(
			`{"kind":"tool","name":"python","reason":"legacy run token"}`))
	if err != nil {
		t.Fatalf("build the ops request: %v", err)
	}
	opsReq.Header.Set("Content-Type", "application/json")
	opsReq.Header.Set("Authorization", "Bearer "+raw)
	opsRes, err := w.srv.Client().Do(opsReq)
	if err != nil {
		t.Fatalf("ops Stop: %v", err)
	}
	_ = opsRes.Body.Close()
	if opsRes.StatusCode != http.StatusUnauthorized {
		t.Errorf("ops Stop: status = %d, want %d", opsRes.StatusCode, http.StatusUnauthorized)
	}

	// Nothing the run token asked for happened: no switch was written and
	// no ingress call reached the runtime.
	if got := w.sender.snapshot(); got.service != "" {
		t.Errorf("a legacy run token reached %s/%s/%s", got.service, got.key, got.handler)
	}
	if keys := opsSwitchKeys(ctx, t, w.js); len(keys) != 0 {
		t.Errorf("the refused calls wrote %v, want no switches", keys)
	}
}

// postBearerStatus POSTs one unary Connect JSON request with the bearer
// attached and returns the HTTP status.
func postBearerStatus(t *testing.T, srv *httptest.Server, path, bearer string) int {
	t.Helper()
	return postStatusBody(t, srv, path, "application/json", "{}", bearer)
}

// postBearerStreamStatus POSTs one server-streaming Connect request in the
// protocol's enveloped form, the only content type a streaming handler
// accepts, and returns the HTTP status.
func postBearerStreamStatus(t *testing.T, srv *httptest.Server, path, bearer string) int {
	t.Helper()
	status, _ := postBearerStream(t, srv, path, bearer)
	return status
}

// postBearerStream returns the HTTP status of one server-streaming Connect
// request and the Connect code its end-stream frame carries. A streaming
// refusal keeps the 200 status and delivers the code in the frame's error
// member, so the status alone cannot tell a refusal from a served stream.
func postBearerStream(t *testing.T, srv *httptest.Server, path, bearer string) (int, string) {
	t.Helper()
	body := append([]byte{0, 0, 0, 0, 2}, []byte("{}")...) // one empty message
	status, data := postStatusBodyBytes(t, srv, path, "application/connect+json", body, bearer)
	// A refusal sends no message frames, so the first envelope is the
	// end-stream one; walk to it either way.
	for len(data) >= 5 {
		flags := data[0]
		size := int(binary.BigEndian.Uint32(data[1:5]))
		if len(data) < 5+size {
			break
		}
		frame := data[5 : 5+size]
		data = data[5+size:]
		if flags&0x02 == 0 {
			continue
		}
		var end struct {
			Error *struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(frame, &end); err != nil {
			t.Fatalf("POST %s: decode the end-stream frame: %v", path, err)
		}
		if end.Error != nil {
			return status, end.Error.Code
		}
		return status, ""
	}
	return status, ""
}

// postStatusBody POSTs body with contentType and the bearer attached, and
// returns the HTTP status.
func postStatusBody(t *testing.T, srv *httptest.Server, path, contentType, body, bearer string) int {
	t.Helper()
	status, _ := postStatusBodyBytes(t, srv, path, contentType, []byte(body), bearer)
	return status
}

// postStatusBodyBytes POSTs body with contentType and the bearer attached,
// and returns the HTTP status with the whole response body.
func postStatusBodyBytes(t *testing.T, srv *httptest.Server, path, contentType string, body []byte, bearer string) (int, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("build POST %s: %v", path, err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Connect-Protocol-Version", "1")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("POST %s: read the response: %v", path, err)
	}
	return res.StatusCode, data
}

// TestUnsignedRPCsNotServed proves the legacy routes are gone outright, not
// left answering an authentication question (RM-1): each answers the mux's
// 404, never 401 or 403, with or without a legacy run token.
func TestUnsignedRPCsNotServed(t *testing.T) {
	t.Parallel()
	w := startLegacyRemovedWorld(t)

	post := map[string]func(*testing.T, *httptest.Server, string, string) int{
		"unary":    postBearerStatus,
		"streaming": postBearerStreamStatus,
	}
	routes := []struct {
		path string
		kind string
	}{
		{"/laenenai.agentruntime.v1.ThreadService/SendMessage", "unary"},
		{"/laenenai.agentruntime.v1.ThreadService/ListModels", "unary"},
		{"/laenenai.agentruntime.v1.ThreadService/EndThread", "unary"},
		{"/laenenai.agentruntime.v1.ThreadService/GetArtifact", "streaming"},
	}
	for _, route := range routes {
		for name, bearer := range map[string]string{"without a token": "", "with a run token": legacyRunToken(t)} {
			if status := post[route.kind](t, w.srv, route.path, bearer); status != http.StatusNotFound {
				t.Errorf("POST %s (%s): status = %d, want 404", route.path, name, status)
			}
		}
	}
}

// TestV1OutputGrantRefused proves an app sending the deleted v1 grant shape —
// the map-form `output_grant` the legacy request accepted — is refused with
// invalid_argument by the app SendMessage and never silently accepted: the
// app request's grant is the ordered FormField form (Kin review 13, ruling
// R3).
func TestV1OutputGrantRefused(t *testing.T) {
	t.Parallel()
	w := startLegacyRemovedWorld(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	body := `{"threadId":"s1","messages":[{"id":"m1","role":"user","content":"export it"}],` +
		`"outputGrant":{"url":"https://s3.example/app-artifacts","fields":{"key":"dev/t/${filename}"},` +
		`"maxBytes":1048576,"expires":"` + time.Now().Add(time.Minute).UTC().Format(time.RFC3339) + `"}}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		w.srv.URL+"/laenenai.agentruntime.threads.v1.ThreadService/SendMessage", strings.NewReader(body))
	if err != nil {
		t.Fatalf("build the request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := w.srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST the app SendMessage: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d: the map-form grant must be refused, never accepted", res.StatusCode, http.StatusBadRequest)
	}
	var refusal struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(res.Body).Decode(&refusal); err != nil {
		t.Fatalf("decode the refusal: %v", err)
	}
	if refusal.Code != connect.CodeInvalidArgument.String() {
		t.Errorf("code = %q, want %q", refusal.Code, connect.CodeInvalidArgument.String())
	}
}
