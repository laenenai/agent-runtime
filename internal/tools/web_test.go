package tools_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/tools"
)

func invokeWeb(t *testing.T, cfg tools.WebConfig, name, args string) tools.Result {
	t.Helper()

	r := tools.NewRegistry(tools.WebTools(cfg)...)
	res, err := r.Invoke(context.Background(), testEnv(), llm.ToolCall{
		ID:        "call-1",
		Name:      name,
		Arguments: json.RawMessage(args),
	})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return res
}

func TestFetchURLConvertsHTML(t *testing.T) {
	t.Parallel()

	const page = `<!doctype html>
<html>
<head>
  <title>Page title</title>
  <style>.x { color: red }</style>
  <script>var secret = "SCRIPT-CONTENT";</script>
</head>
<body>
  <nav>NAV-CONTENT</nav>
  <h1>Readable heading</h1>
  <p>Hello <a href="https://example.test/page">link text</a>.</p>
</body>
</html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, page)
	}))
	defer srv.Close()

	res := invokeWeb(t, tools.WebConfig{HTTP: srv.Client()}, "fetch_url", fmt.Sprintf(`{"url":%q}`, srv.URL))
	if res.IsError {
		t.Fatalf("fetch_url: %s", res.Content)
	}
	for _, want := range []string{
		"Readable heading",
		"Hello",
		"[link text](https://example.test/page)",
		`<untrusted_content source="` + srv.URL + `">`,
		"</untrusted_content>",
	} {
		if !strings.Contains(res.Content, want) {
			t.Errorf("Content does not contain %q:\n%s", want, res.Content)
		}
	}
	for _, banned := range []string{"SCRIPT-CONTENT", "NAV-CONTENT"} {
		if strings.Contains(res.Content, banned) {
			t.Errorf("Content contains stripped content %q:\n%s", banned, res.Content)
		}
	}
}

func TestFetchURLRejectsNonHTTP(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{"file:///etc/passwd", "ftp://example.test/x"} {
		t.Run(raw, func(t *testing.T) {
			t.Parallel()
			res := invokeWeb(t, tools.WebConfig{}, "fetch_url", fmt.Sprintf(`{"url":%q}`, raw))
			if !res.IsError {
				t.Fatalf("fetch_url(%s) is not an error result: %q", raw, res.Content)
			}
			if !strings.Contains(res.Content, "http") {
				t.Errorf("Content = %q, want it to name the supported schemes", res.Content)
			}
		})
	}
}

func TestFetchURLRefusesLoopback(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "should never be fetched")
	}))
	defer srv.Close()

	// No HTTP override: fetch_url uses the netguard client, which must refuse
	// a URL whose host is loopback even though httptest can serve it.
	res := invokeWeb(t, tools.WebConfig{}, "fetch_url", fmt.Sprintf(`{"url":%q}`, srv.URL))
	if !res.IsError {
		t.Fatalf("fetch_url(loopback) is not an error result: %q", res.Content)
	}
	if !strings.Contains(res.Content, "not allowed") {
		t.Errorf("Content = %q, want a netguard refusal", res.Content)
	}
}

func TestFetchURLTruncates(t *testing.T) {
	t.Parallel()

	const body = 40 << 10
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, strings.Repeat("a", body))
	}))
	defer srv.Close()

	res := invokeWeb(t, tools.WebConfig{HTTP: srv.Client()}, "fetch_url", fmt.Sprintf(`{"url":%q}`, srv.URL))
	if res.IsError {
		t.Fatalf("fetch_url: %s", res.Content)
	}
	openIdx := strings.Index(res.Content, ">")
	closeIdx := strings.LastIndex(res.Content, "</untrusted_content>")
	if openIdx < 0 || closeIdx < openIdx {
		t.Fatalf("Content is not wrapped in untrusted_content:\n%s", res.Content)
	}
	inner := strings.TrimSpace(res.Content[openIdx+1 : closeIdx])
	if !strings.HasSuffix(inner, "[truncated]") {
		t.Errorf("Content does not end with [truncated]:\n%.200s", inner)
	}
	if len(inner) > 32<<10 {
		t.Errorf("inner content is %d bytes, want at most 32 KiB", len(inner))
	}
	if strings.Count(inner, "a") < 30<<10 {
		t.Errorf("inner content kept only %d bytes of the page, want close to 32 KiB", strings.Count(inner, "a"))
	}
}

func TestWebSearchFormatsAndWraps(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/search" {
			http.Error(w, "unexpected path", http.StatusNotFound)
			return
		}
		q := r.URL.Query()
		if q.Get("q") != "golang" || q.Get("format") != "json" {
			http.Error(w, "unexpected query", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"results":[
			{"title":"Result 1","url":"https://example.test/1","content":"Snippet 1"},
			{"title":"Result 2","url":"https://example.test/2","content":"Snippet 2"},
			{"title":"Result 3","url":"https://example.test/3","content":"Snippet 3"},
			{"title":"Result 4","url":"https://example.test/4","content":"Snippet 4"},
			{"title":"Result 5","url":"https://example.test/5","content":"Snippet 5"},
			{"title":"Result 6","url":"https://example.test/6","content":"Snippet 6"},
			{"title":"Result 7","url":"https://example.test/7","content":"Snippet 7"},
			{"title":"Result 8","url":"https://example.test/8","content":"Snippet 8"},
			{"title":"Result 9","url":"https://example.test/9","content":"Snippet 9"}
		]}`)
	}))
	defer srv.Close()

	res := invokeWeb(t, tools.WebConfig{SearxURL: srv.URL}, "web_search", `{"query":"golang"}`)
	if res.IsError {
		t.Fatalf("web_search: %s", res.Content)
	}
	for _, want := range []string{
		`<untrusted_content source="web_search">`,
		"1. Result 1 — https://example.test/1\n   Snippet 1",
		"8. Result 8 — https://example.test/8\n   Snippet 8",
		"</untrusted_content>",
	} {
		if !strings.Contains(res.Content, want) {
			t.Errorf("Content does not contain %q:\n%s", want, res.Content)
		}
	}
	if strings.Contains(res.Content, "Result 9") {
		t.Errorf("Content has more than 8 results:\n%s", res.Content)
	}

	limited := invokeWeb(t, tools.WebConfig{SearxURL: srv.URL}, "web_search",
		`{"query":"golang","max_results":2}`)
	if limited.IsError {
		t.Fatalf("web_search max_results: %s", limited.Content)
	}
	if !strings.Contains(limited.Content, "Result 2") {
		t.Errorf("limited result is missing result 2:\n%s", limited.Content)
	}
	if strings.Contains(limited.Content, "Result 3") {
		t.Errorf("max_results=2 returned a third result:\n%s", limited.Content)
	}
}

func TestWebToolsKind(t *testing.T) {
	t.Parallel()

	for _, tool := range tools.WebTools(tools.WebConfig{}) {
		if got := tool.Kind(); got != tools.KindLocal {
			t.Errorf("%s kind = %q, want %q", tool.Spec().Name, got, tools.KindLocal)
		}
	}
}
