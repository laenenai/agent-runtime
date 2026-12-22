package apigw

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	v1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
)

// TestUnaryRequestBodyLimit proves an oversized unary request is rejected at
// the HTTP boundary, before authentication or payload decoding can buffer it.
func TestUnaryRequestBodyLimit(t *testing.T) {
	handler := New(Config{MaxDevFileBytes: 1}, nil, nil)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost,
		v1connect.ThreadServiceSendMessageProcedure, bytes.NewReader(make([]byte, 8<<20)))
	req.Header.Set("Content-Type", "application/json")
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", resp.Code, http.StatusRequestEntityTooLarge)
	}
}
