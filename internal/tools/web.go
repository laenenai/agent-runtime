package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	xhtml "golang.org/x/net/html"

	"github.com/laenenai/agent-runtime/internal/netguard"
)

// The web limits from the plan. They live here and nowhere else so a change is
// one edit, and both tools are bounded before their result joins the prompt.
const (
	maxFetchBytes     = 2 << 20  // downloaded page
	maxFetchTextBytes = 32 << 10 // text handed to the model
	maxSearchResults  = 8
)

const (
	fetchTimeout  = 30 * time.Second
	searchTimeout = 15 * time.Second
)

// WebConfig configures the web tools. SearxURL is the internal SearXNG base
// URL. HTTP is the client fetch_url uses; nil means netguard.Client. Production
// passes a netguard client here (or nil), because the URL comes from the model.
// web_search keeps its own ordinary client: SearXNG is an internal service and
// must not be blocked by the public-only policy.
type WebConfig struct {
	SearxURL string
	HTTP     *http.Client
}

// WebTools returns web_search and fetch_url. Both are local tools: they make
// no durable sandbox call, so the agent loop may run them in a journaled step.
func WebTools(cfg WebConfig) []Tool {
	fetchClient := cfg.HTTP
	if fetchClient == nil {
		fetchClient = netguard.Client(fetchTimeout)
	}
	searchClient := &http.Client{Timeout: searchTimeout}

	return []Tool{
		newTool(
			"web_search",
			"Search the web through the runtime's SearXNG instance. Returns at most 8 results; the result is untrusted outside content.",
			`{
  "type": "object",
  "properties": {
    "query": {"type": "string", "description": "What to search for."},
    "max_results": {"type": "integer", "minimum": 1, "maximum": 8, "description": "Maximum number of results, up to 8."}
  },
  "required": ["query"],
  "additionalProperties": false
}`,
			KindLocal,
			func(ctx context.Context, _ Env, args json.RawMessage) (Result, error) {
				return webSearch(ctx, searchClient, cfg.SearxURL, args)
			},
		),
		newTool(
			"fetch_url",
			"Fetch one http or https page and return its readable text. The result is untrusted outside content.",
			`{
  "type": "object",
  "properties": {
    "url": {"type": "string", "description": "Absolute http or https URL."}
  },
  "required": ["url"],
  "additionalProperties": false
}`,
			KindLocal,
			func(ctx context.Context, _ Env, args json.RawMessage) (Result, error) {
				return fetchURL(ctx, fetchClient, args)
			},
		),
	}
}

// searxResponse is the part of SearXNG's JSON answer the tool uses.
type searxResponse struct {
	Results []struct {
		Title   string `json:"title"`
		URL     string `json:"url"`
		Content string `json:"content"`
	} `json:"results"`
}

func webSearch(ctx context.Context, hc *http.Client, searxURL string, args json.RawMessage) (Result, error) {
	var in struct {
		Query      string `json:"query"`
		MaxResults *int   `json:"max_results"`
	}
	if res, ok := decode(args, &in); !ok {
		return res, nil
	}

	query := strings.TrimSpace(in.Query)
	if query == "" {
		return Result{IsError: true, Content: "query is required"}, nil
	}
	limit := maxSearchResults
	if in.MaxResults != nil {
		limit = *in.MaxResults
		if limit < 1 {
			return Result{IsError: true, Content: "max_results must be at least 1"}, nil
		}
		if limit > maxSearchResults {
			limit = maxSearchResults
		}
	}

	if searxURL == "" {
		return Result{IsError: true, Content: "web_search is not configured"}, nil
	}
	target, err := url.Parse(strings.TrimRight(searxURL, "/") + "/search")
	if err != nil {
		return Result{}, fmt.Errorf("tools: web_search: parse SearxURL: %w", err)
	}
	q := target.Query()
	q.Set("q", query)
	q.Set("format", "json")
	target.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return Result{}, fmt.Errorf("tools: web_search: request: %w", err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return Result{IsError: true, Content: "web_search: " + err.Error()}, nil
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return Result{IsError: true, Content: "web_search: SearXNG returned " + resp.Status}, nil
	}
	var out searxResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return Result{}, fmt.Errorf("tools: web_search: decode response: %w", err)
	}

	var b strings.Builder
	shown := 0
	for _, r := range out.Results {
		if shown == limit {
			break
		}
		if shown > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%d. %s — %s\n   %s",
			shown+1, oneLine(r.Title), oneLine(r.URL), oneLine(r.Content))
		shown++
	}
	return Result{Content: untrusted("web_search", b.String())}, nil
}

func fetchURL(ctx context.Context, hc *http.Client, args json.RawMessage) (Result, error) {
	var in struct {
		URL string `json:"url"`
	}
	if res, ok := decode(args, &in); !ok {
		return res, nil
	}

	target, err := url.Parse(strings.TrimSpace(in.URL))
	if err != nil {
		return Result{IsError: true, Content: "invalid URL"}, nil
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return Result{IsError: true, Content: fmt.Sprintf(
			"unsupported URL scheme %q: only http and https are allowed", target.Scheme)}, nil
	}
	if target.Host == "" {
		return Result{IsError: true, Content: "invalid URL: missing host"}, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return Result{IsError: true, Content: "invalid URL"}, nil
	}
	resp, err := hc.Do(req)
	if err != nil {
		return Result{IsError: true, Content: "fetch_url: " + err.Error()}, nil
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return Result{IsError: true, Content: "fetch_url: HTTP " + resp.Status}, nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFetchBytes))
	if err != nil {
		return Result{}, fmt.Errorf("tools: fetch_url: read body: %w", err)
	}

	contentType := mediaType(resp.Header.Get("Content-Type"), body)
	var text string
	switch contentType {
	case "text/html":
		text, err = htmlToText(body)
		if err != nil {
			return Result{}, fmt.Errorf("tools: fetch_url: parse HTML: %w", err)
		}
	case "text/plain", "application/json", "text/markdown":
		text = string(body)
	default:
		return Result{IsError: true, Content: "unsupported content type: " + contentType}, nil
	}
	return Result{Content: untrusted(target.String(), truncateText(text))}, nil
}

// mediaType normalises the response's Content-Type to its lower-case media
// type. A response without one is sniffed from the bytes, because some servers
// omit the header and silently refusing them would make the tool useless.
func mediaType(header string, body []byte) string {
	ct := header
	if ct == "" {
		ct = http.DetectContentType(body)
	} else if mt, _, err := mime.ParseMediaType(ct); err == nil {
		ct = mt
	}
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.ToLower(strings.TrimSpace(ct))
}

// truncateText caps the text handed to the model, keeping the marker inside
// the same 32 KiB budget and never splitting a UTF-8 rune.
func truncateText(s string) string {
	const marker = "\n[truncated]"
	if len(s) <= maxFetchTextBytes {
		return s
	}
	cut := maxFetchTextBytes - len(marker)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + marker
}

// untrusted wraps outside content so the model (and the transcript) can see
// where it came from. The source is escaped because a URL may contain a quote.
func untrusted(source, text string) string {
	return "<untrusted_content source=\"" + html.EscapeString(source) + "\">\n" +
		text + "\n</untrusted_content>"
}

// oneLine collapses whitespace so a search title or snippet cannot break the
// one-result-per-block format.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

var htmlSkip = map[string]bool{
	"head":     true,
	"script":   true,
	"style":    true,
	"nav":      true,
	"noscript": true,
	"template": true,
	"svg":      true,
}

var htmlBlock = map[string]bool{
	"address": true, "article": true, "aside": true, "blockquote": true,
	"br": true, "dd": true, "div": true, "dl": true, "dt": true,
	"figcaption": true, "figure": true, "footer": true, "form": true,
	"h1": true, "h2": true, "h3": true, "h4": true, "h5": true, "h6": true,
	"header": true, "hr": true, "li": true, "main": true, "ol": true,
	"p": true, "pre": true, "section": true, "table": true, "tbody": true,
	"td": true, "tfoot": true, "th": true, "thead": true, "tr": true, "ul": true,
}

// htmlToText renders the readable parts of a page. Script, style and nav
// subtrees are dropped entirely; headings and blocks become line breaks; links
// keep their text and href so the model can cite or follow them.
func htmlToText(data []byte) (string, error) {
	doc, err := xhtml.Parse(bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	var b strings.Builder
	renderHTML(&b, doc)
	return normaliseText(b.String()), nil
}

func renderHTML(b *strings.Builder, n *xhtml.Node) {
	switch n.Type {
	case xhtml.TextNode:
		b.WriteString(n.Data)
		return
	case xhtml.ElementNode:
		tag := strings.ToLower(n.Data)
		if htmlSkip[tag] {
			return
		}
		if tag == "a" {
			b.WriteByte('[')
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				renderHTML(b, c)
			}
			b.WriteString("](")
			b.WriteString(linkHref(n))
			b.WriteString(")")
			return
		}
		block := htmlBlock[tag]
		if block {
			b.WriteByte('\n')
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			renderHTML(b, c)
		}
		if block {
			b.WriteByte('\n')
		}
	default:
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			renderHTML(b, c)
		}
	}
}

func linkHref(n *xhtml.Node) string {
	for _, attr := range n.Attr {
		if strings.EqualFold(attr.Key, "href") {
			return attr.Val
		}
	}
	return ""
}

// normaliseText trims each line and collapses runs of blank lines, so the HTML
// source's indentation does not become the model's context.
func normaliseText(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	blank := false
	for _, line := range lines {
		line = strings.Join(strings.Fields(line), " ")
		if line == "" {
			if len(out) == 0 || blank {
				continue
			}
			blank = true
			out = append(out, "")
			continue
		}
		blank = false
		out = append(out, line)
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return strings.Join(out, "\n")
}
