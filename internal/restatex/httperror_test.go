package restatex_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/restatex"
)

// rawBody is a Restate error document that names an invocation id, the way
// Restate's own error bodies can.
const rawBody = `{"code":"META0003","message":"invocation inv_1SECRETINVOCATIONID0000 not found"}`

// TestHTTPErrorNeverRendersBody (R3 Task 16h): an ingress failure's error
// never carries Restate's raw response body, in any rendering a log line or
// a wrapped error can reach; only Debug() returns it.
func TestHTTPErrorNeverRendersBody(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, rawBody)
	}))
	t.Cleanup(srv.Close)
	ing := &restatex.Ingress{BaseURL: srv.URL, HC: srv.Client()}
	err := ing.Call(context.Background(), "Thread", "s1", "Settings", nil, nil)
	var herr *restatex.HTTPError
	if !errors.As(err, &herr) || herr.Status != http.StatusNotFound {
		t.Fatalf("err = %v, want a 404 *restatex.HTTPError", err)
	}
	if herr.Debug() != rawBody {
		t.Fatalf("Debug() = %q, want the raw body", herr.Debug())
	}
	wrapped := fmt.Errorf("caller: %w", err)
	var jsonLog, textLog bytes.Buffer
	slog.New(slog.NewJSONHandler(&jsonLog, nil)).Warn("x", "error", err, "herr", herr)
	slog.New(slog.NewTextHandler(&textLog, nil)).Warn("x", "error", err, "herr", herr)
	js, _ := json.Marshal(herr)
	renderings := map[string]string{
		"Error()":         err.Error(),
		"wrapped Error()": wrapped.Error(),
		"%v":              fmt.Sprintf("%v", herr),
		"%+v":             fmt.Sprintf("%+v", herr),
		"%#v":             fmt.Sprintf("%#v", herr),
		"%s":              fmt.Sprintf("%s", herr),
		"%q":              fmt.Sprintf("%q", herr),
		"%v value":        fmt.Sprintf("%v", *herr),
		"%+v value":       fmt.Sprintf("%+v", *herr),
		"slog JSON":       jsonLog.String(),
		"slog text":       textLog.String(),
		"json":            string(js),
	}
	for name, out := range renderings {
		if strings.Contains(out, "SECRETINVOCATIONID") || strings.Contains(out, "META0003") {
			t.Errorf("%s renders the raw body: %s", name, out)
		}
	}
	if !strings.Contains(err.Error(), "404") {
		t.Errorf("Error() = %q, want the status", err.Error())
	}
	if e := restatex.NewHTTPError(http.StatusConflict, rawBody); e.Status != http.StatusConflict || e.Debug() != rawBody || strings.Contains(e.Error(), "SECRET") {
		t.Errorf("NewHTTPError = %d %q %q", e.Status, e.Debug(), e.Error())
	}
}

// TestTransportErrorNamesNoPath (R3 Task 16h): a transport failure names
// neither the URL nor the path, which can carry an awakeable id (and so an
// invocation id), a run id or a tenant key.
func TestTransportErrorNamesNoPath(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	base := srv.URL
	srv.Close()
	ing := &restatex.Ingress{BaseURL: base}
	err := ing.ResolveAwakeable(context.Background(), "sign_1SECRETAWAKEABLEID", "x")
	if err == nil {
		t.Fatal("a closed server answered")
	}
	if strings.Contains(err.Error(), "SECRETAWAKEABLEID") || strings.Contains(err.Error(), "/restate/") || strings.Contains(err.Error(), base) {
		t.Fatalf("transport error names the path: %v", err)
	}
	err = ing.Call(context.Background(), "Run", "run-SECRET", "Cancel", nil, nil)
	if err == nil || strings.Contains(err.Error(), "run-SECRET") {
		t.Fatalf("transport error names the key: %v", err)
	}
}
