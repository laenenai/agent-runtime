package vhost_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/ratelimit"
)

// TestRouterLogsNoTokenOrURL captures everything the router logs at debug
// level, under both standard handlers, while driving an RPC call, a bundle
// GET whose name carries %2F and a misdirected request. No token, no JWKS
// URL and no raw path may appear; the bundle route template must.
func TestRouterLogsNoTokenOrURL(t *testing.T) {
	t.Parallel()

	drive := func(newLogger func(*bytes.Buffer) *slog.Logger) (logs, status, fetch, jwks string) {
		var buf bytes.Buffer
		logger := newLogger(&buf)
		runtime := apphosttest.NewRuntime(t, deploymentID)
		apps := []config.App{testApp(t, "appa", issuerA, "appa-skills", runtime)}
		env := newEnv(t, ratelimit.Defaults, logger, apps, runtime)

		status = runtime.Mint(t, apps[0], "skills.status", nil)
		if got := env.do(http.MethodPost, hostA, hostA, statusPath, status); got.Code != http.StatusOK {
			t.Fatalf("RPC call: status = %d", got.Code)
		}
		fetch = runtime.Mint(t, apps[0], "skills.fetch", nil)
		bundlePath := "/skills/v1/bundles/org%2Fdemo/sha256:" + sixtyFourHex
		if got := env.do(http.MethodGet, hostA, hostA, bundlePath, fetch); got.Code != http.StatusOK {
			t.Fatalf("bundle GET: status = %d", got.Code)
		}
		if got := env.do(http.MethodPost, hostA, "other.apphost.example.eu", statusPath, status); got.Code != http.StatusMisdirectedRequest {
			t.Fatalf("misdirected request: status = %d", got.Code)
		}
		return buf.String(), status, fetch, runtime.JWKSURL()
	}

	for _, handler := range []struct {
		name      string
		newLogger func(*bytes.Buffer) *slog.Logger
	}{
		{"json", func(buf *bytes.Buffer) *slog.Logger {
			return slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		}},
		{"text", func(buf *bytes.Buffer) *slog.Logger {
			return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		}},
	} {
		t.Run(handler.name, func(t *testing.T) {
			logs, status, fetch, jwks := drive(handler.newLogger)

			if strings.Contains(logs, status) || strings.Contains(logs, fetch) {
				t.Fatal("a call token appears in the logs")
			}
			if strings.Contains(logs, jwks) {
				t.Fatal("the JWKS URL appears in the logs")
			}
			if strings.Contains(logs, "%2F") || strings.Contains(logs, "org/demo") {
				t.Fatalf("the raw bundle path appears in the logs:\n%s", logs)
			}
			if !strings.Contains(logs, "/skills/v1/bundles/{name}/{hash}") {
				t.Fatalf("the bundle route template is absent from the logs:\n%s", logs)
			}
		})
	}
}
