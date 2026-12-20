package restateadmin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// TestTokenCompareFixedLength (16e approval note 1): the client token check
// compares fixed-length digests, so a presented token's length never changes
// what is compared, and a match still needs the exact token.
func TestTokenCompareFixedLength(t *testing.T) {
	var mu sync.Mutex
	var lengths [][2]int
	prev := constantTimeCompare
	constantTimeCompare = func(a, b []byte) int {
		mu.Lock()
		lengths = append(lengths, [2]int{len(a), len(b)})
		mu.Unlock()
		return prev(a, b)
	}
	t.Cleanup(func() { constantTimeCompare = prev })

	p, err := NewProxy(ProxyConfig{AdminURL: "http://127.0.0.1:1", ClientToken: "the-token", AllowedHosts: []string{"proxy.test"}})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	for _, auth := range []string{"", "Bearer x", "Bearer the-token", "Bearer the-token-and-much-more-" + strings.Repeat("y", 200)} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://proxy.test/query", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		// GET with the right token passes auth and is refused for its method;
		// any other token is refused for auth. Both are 403.
		if rec.Code != http.StatusForbidden {
			t.Errorf("%q: %d, want 403", auth, rec.Code)
		}
	}
	mu.Lock()
	got := append([][2]int(nil), lengths...)
	mu.Unlock()
	if len(got) != 4 {
		t.Fatalf("compared %d times, want 4", len(got))
	}
	for _, l := range got {
		if l[0] != l[1] || l[0] != 32 {
			t.Errorf("compared inputs of length %v, want two 32-byte digests", l)
		}
	}
	if !p.tokenMatches("Bearer the-token") || p.tokenMatches("Bearer the-token ") || p.tokenMatches("the-token") {
		t.Error("tokenMatches does not require the exact bearer token")
	}
}

// TestUpstreamWaitFitsWriteTimeout (16e approval note 3): a request that
// waits for the upstream slot and then for the admin API must still be able
// to write its answer before the server's write deadline.
func TestUpstreamWaitFitsWriteTimeout(t *testing.T) {
	t.Parallel()
	if upstreamSlotWait+upstreamTimeout >= ServerWriteTimeout {
		t.Errorf("upstreamSlotWait (%v) + upstreamTimeout (%v) = %v, want < ServerWriteTimeout (%v)",
			upstreamSlotWait, upstreamTimeout, upstreamSlotWait+upstreamTimeout, ServerWriteTimeout)
	}
}
