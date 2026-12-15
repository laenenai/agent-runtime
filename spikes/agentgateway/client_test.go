package agentgateway_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	defaultGatewayURL = "http://localhost:3000/mcp"
	issuer            = "agentgateway.dev"
	audience          = "agent-runtime"
	keyID             = "spike-2026-12"
	authzLog          = "out/authz.log"
)

// TestGatewayAuthz is the spike's acceptance test. It needs the compose stack
// started by hand:
//
//	docker compose -f spikes/agentgateway/compose.yaml up -d --build
//	(cd spikes/agentgateway && SPIKE_AGENTGATEWAY=1 mise exec -- go test ./...)
func TestGatewayAuthz(t *testing.T) {
	skipUnlessSpike(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	sess := connectMCP(ctx, t, signedJWT(t, map[string]any{
		"tenant": "t1",
		"run":    "r1",
	}))
	defer closeSession(t, sess)

	tools, err := sess.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if !hasTool(tools, "echo") {
		t.Fatalf("tools/list did not include echo: %+v", tools.Tools)
	}
	if hasTool(tools, "delete_all") {
		t.Fatalf("tools/list exposed delete_all despite the CEL authorization policy")
	}

	res, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "echo",
		Arguments: map[string]any{"text": "hi"},
	})
	if err != nil {
		t.Fatalf("echo was denied: %v", err)
	}
	if res.IsError {
		t.Fatalf("echo returned a tool error: %+v", res.Content)
	}
	if len(res.Content) != 1 {
		t.Fatalf("echo returned %d content items, want 1", len(res.Content))
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok || text.Text != "hi" {
		t.Fatalf("echo content = %#v, want text %q", res.Content[0], "hi")
	}

	_, err = sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "delete_all",
		Arguments: map[string]any{"confirm": true},
	})
	if err == nil {
		t.Fatalf("delete_all was not denied")
	}
	t.Logf("delete_all denial: %v", err)

	logs := waitForAuthzLog(t, `"tool":"delete_all"`)
	if !strings.Contains(logs, `"confirm":true`) {
		t.Fatalf("authz log has no delete_all arguments; log:\n%s", logs)
	}
	if !strings.Contains(logs, `"tenant":"t1"`) || !strings.Contains(logs, `"run":"r1"`) {
		t.Fatalf("authz log has no JWT claims; log:\n%s", logs)
	}
}

// TestGatewayAuthzScope checks the RFC 8693 design directly: the token's
// scope claim must equal the MCP tool name the client is calling.
func TestGatewayAuthzScope(t *testing.T) {
	skipUnlessSpike(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	t.Run("matching scope allows the tool", func(t *testing.T) {
		sess := connectMCP(ctx, t, signedJWT(t, map[string]any{
			"tenant": "t9",
			"run":    "r9",
			"scope":  "echo",
		}))
		defer closeSession(t, sess)

		if _, err := sess.CallTool(ctx, &mcp.CallToolParams{
			Name:      "echo",
			Arguments: map[string]any{"text": "scoped"},
		}); err != nil {
			t.Fatalf("echo with scope=echo was denied: %v", err)
		}
	})

	t.Run("mismatched scope denies the tool", func(t *testing.T) {
		sess := connectMCP(ctx, t, signedJWT(t, map[string]any{
			"tenant": "t9",
			"run":    "r8",
			"scope":  "crm.get_account",
		}))
		defer closeSession(t, sess)

		if _, err := sess.CallTool(ctx, &mcp.CallToolParams{
			Name:      "echo",
			Arguments: map[string]any{"text": "wrong scope"},
		}); err == nil {
			t.Fatalf("echo with scope=crm.get_account was allowed")
		} else {
			t.Logf("scope mismatch denial: %v", err)
		}
	})
}

// TestGatewayCELDeniesDeleteAll isolates native MCP authorization from
// ext_authz. Start a second gateway with config.cel-only.yaml on :3101 (see
// docs/spikes/2026-12-agentgateway.md) and run:
//
//	(cd spikes/agentgateway && \
//	  SPIKE_AGENTGATEWAY=1 SPIKE_CEL_ONLY=1 SPIKE_GATEWAY_URL=http://localhost:3101/mcp \
//	  mise exec -- go test ./... -run TestGatewayCELDeniesDeleteAll -v)
func TestGatewayCELDeniesDeleteAll(t *testing.T) {
	skipUnlessSpike(t)
	if os.Getenv("SPIKE_CEL_ONLY") != "1" {
		t.Skip("set SPIKE_CEL_ONLY=1 with a gateway running config.cel-only.yaml")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	sess := connectMCP(ctx, t, signedJWT(t, map[string]any{
		"tenant": "t1",
		"run":    "r7",
	}))
	defer closeSession(t, sess)

	if _, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "delete_all",
		Arguments: map[string]any{"confirm": true},
	}); err == nil {
		t.Fatalf("delete_all was allowed by native CEL")
	} else {
		t.Logf("native CEL denial: %v", err)
	}
}

// TestGatewayRejectsBadJWT proves jwtAuth is in strict mode: an unauthenticated
// or invalid token is rejected before MCP processing.
func TestGatewayRejectsBadJWT(t *testing.T) {
	skipUnlessSpike(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"bad-client","version":"0.1.0"}}}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, gatewayEndpoint(), strings.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer not-a-jwt")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST initialize: %v", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			t.Logf("close response body: %v", err)
		}
	}()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid JWT got HTTP %d, want 401", resp.StatusCode)
	}
}

func skipUnlessSpike(t *testing.T) {
	t.Helper()
	if os.Getenv("SPIKE_AGENTGATEWAY") != "1" {
		t.Skip("set SPIKE_AGENTGATEWAY=1 and start spikes/agentgateway/compose.yaml")
	}
	if testing.Short() {
		t.Skip("agentgateway spike needs the compose stack")
	}
}

func gatewayEndpoint() string {
	endpoint := os.Getenv("SPIKE_GATEWAY_URL")
	if endpoint == "" {
		endpoint = defaultGatewayURL
	}
	return endpoint
}

// connectMCP retries because `docker compose up -d` returns before the
// gateway and its two backends are ready.
func connectMCP(ctx context.Context, t *testing.T, token string) *mcp.ClientSession {
	t.Helper()
	endpoint := gatewayEndpoint()
	var lastErr error
	for {
		client := mcp.NewClient(&mcp.Implementation{
			Name:    "spike-client",
			Version: "0.1.0",
		}, nil)
		sess, err := client.Connect(ctx, &mcp.StreamableClientTransport{
			Endpoint: endpoint,
			HTTPClient: &http.Client{
				Transport: bearerTransport{token: token},
				Timeout:   20 * time.Second,
			},
			DisableStandaloneSSE: true,
		}, nil)
		if err == nil {
			t.Logf("connected MCP session %q", sess.ID())
			return sess
		}
		lastErr = err
		select {
		case <-ctx.Done():
			t.Fatalf("connect to %s: %v (last error: %v)", endpoint, ctx.Err(), lastErr)
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func closeSession(t *testing.T, sess *mcp.ClientSession) {
	t.Helper()
	if err := sess.Close(); err != nil {
		t.Logf("close session: %v", err)
	}
}

func hasTool(list *mcp.ListToolsResult, name string) bool {
	for _, tool := range list.Tools {
		if tool.Name == name {
			return true
		}
	}
	return false
}

func waitForAuthzLog(t *testing.T, want string) string {
	t.Helper()
	path := authzLog
	deadline := time.Now().Add(5 * time.Second)
	var last string
	for {
		data, err := os.ReadFile(path)
		if err == nil {
			last = string(data)
			if strings.Contains(last, want) {
				return last
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("authz log %s does not contain %q; last contents:\n%s", path, want, last)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

type bearerTransport struct {
	token string
}

func (b bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(clone)
}

func signedJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	key := loadPrivateKey(t)

	now := time.Now()
	payload := map[string]any{
		"iss": issuer,
		"aud": audience,
		"sub": "spike-user",
		"iat": now.Add(-10 * time.Second).Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
	}
	for k, v := range claims {
		payload[k] = v
	}

	header := map[string]any{"alg": "RS256", "typ": "JWT", "kid": keyID}
	unsigned := b64JSON(t, header) + "." + b64JSON(t, payload)
	digest := sha256.Sum256([]byte(unsigned))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign JWT: %v", err)
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func b64JSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal JWT part: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

func loadPrivateKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("jwt", "private.pem"))
	if err != nil {
		t.Fatalf("read test private key: %v", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("test private key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse test private key: %v", err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("test private key is %T, want *rsa.PrivateKey", parsed)
	}
	return key
}
