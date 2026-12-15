package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1/toolsv1connect"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/toolauth"
)

// headerTransport adds a fixed set of headers to every request.
type headerTransport struct {
	base   http.RoundTripper
	header http.Header
}

func (t headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	for name, values := range t.header {
		req.Header[name] = append([]string(nil), values...)
	}
	return t.base.RoundTrip(req)
}

// testToken mints the tool token a toolsd call carries. The scope names the
// tool the test calls; toolsd itself does not re-check it (agentgateway does).
func testToken(t *testing.T, signer *toolauth.Signer, scope string) string {
	t.Helper()
	raw, err := signer.Mint(authn.RunClaims{
		Subject: "u1", Tenant: "t1", Space: "s1", Thread: "th1", Label: "internal",
		Roles: []string{"member"},
	}, toolauth.Act{Run: "r1", Thread: "th1"}, "toolsd", scope)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	return raw
}

// tokenHandler builds toolsd with a verifier for signer, and returns the
// handler and a valid token.
func tokenHandler(t *testing.T, require bool) (http.Handler, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	kid, err := toolauth.KeyID(pub)
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}
	signer := toolauth.NewSigner(priv, kid)

	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(signer.JWKS())
	}))
	t.Cleanup(jwks.Close)

	handler, err := newHandler(config{
		FrankfurterURL:  "http://127.0.0.1:1",
		NagerURL:        "http://127.0.0.1:1",
		OpenMeteoURL:    "http://127.0.0.1:1",
		OpenMeteoGeoURL: "http://127.0.0.1:1",
		RequireToken:    require,
		JWKSURL:         jwks.URL,
		Audience:        "toolsd",
	})
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return handler, testToken(t, signer, "units_convert")
}

func TestRequireToken(t *testing.T) {
	t.Parallel()

	handler, token := tokenHandler(t, true)
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	call := func(authorization string) error {
		t.Helper()
		header := http.Header{}
		if authorization != "" {
			header.Set("Authorization", authorization)
		}
		base := srv.Client().Transport
		if base == nil {
			base = http.DefaultTransport
		}
		client := toolsv1connect.NewUnitsServiceClient(
			&http.Client{Transport: headerTransport{base: base, header: header}},
			srv.URL,
		)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := client.Convert(ctx, connect.NewRequest(&v1.UnitsServiceConvertRequest{
			Value: 1, FromUnit: "km", ToUnit: "m",
		}))
		return err
	}

	if err := call(""); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("call without token: %v (code %v), want Unauthenticated", err, connect.CodeOf(err))
	}
	if err := call("Bearer not-a-token"); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("call with an invalid token: %v (code %v), want Unauthenticated", err, connect.CodeOf(err))
	}
	if err := call("Bearer " + token); err != nil {
		t.Fatalf("call with a valid token: %v", err)
	}
}

// Listing tools is metadata and touches no tenant's data, so the runtime can
// discover tools outside any run. Calling a tool always needs a verified tool
// token when RequireToken is set.
func TestRequireTokenOnlyForCalls(t *testing.T) {
	t.Parallel()

	handler, token := tokenHandler(t, true)
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	sess := mcpSession(t, srv) // initialize without a token must succeed
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := sess.ListTools(ctx, nil); err != nil {
		t.Fatalf("tools/list without a token: %v", err)
	}
	res, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "units_convert",
		Arguments: map[string]any{"value": 1, "from_unit": "km", "to_unit": "m"},
	})
	if err == nil && (res == nil || !res.IsError) {
		t.Fatal("tools/call without a token succeeded; want it refused")
	}

	authed := mcpSessionWithToken(t, srv, token)
	res, err = authed.CallTool(ctx, &mcp.CallToolParams{
		Name:      "units_convert",
		Arguments: map[string]any{"value": 1, "from_unit": "km", "to_unit": "m"},
	})
	if err != nil {
		t.Fatalf("tools/call with a token: %v", err)
	}
	if res.IsError {
		t.Fatalf("tools/call with a token returned an error result: %s", textContent(res))
	}
}
