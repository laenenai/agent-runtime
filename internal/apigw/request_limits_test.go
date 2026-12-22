package apigw

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	v1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
)

// TestUnaryRequestBodyLimit proves an oversized unary request is rejected at
// the HTTP boundary, before authentication or payload decoding can buffer it.
func TestUnaryRequestBodyLimit(t *testing.T) {
	handler := New(Config{MaxDevFileBytes: 1}, nil, nil)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost,
		v1connect.ThreadServiceSendMessageProcedure, bytes.NewReader(make([]byte, 16<<20)))
	req.Header.Set("Content-Type", "application/json")
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", resp.Code, http.StatusRequestEntityTooLarge)
	}
}

// TestWatchRunRequestBodyLimit proves WatchRun's finite request is bounded even
// though its response stream has no whole-response write deadline.
func TestWatchRunRequestBodyLimit(t *testing.T) {
	handler := New(Config{MaxDevFileBytes: 1}, nil, nil)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost,
		v1connect.RunServiceWatchRunProcedure, bytes.NewReader(make([]byte, 16<<20)))
	req.Header.Set("Content-Type", "application/json")
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", resp.Code, http.StatusRequestEntityTooLarge)
	}
}

// TestJSONBodyLimitAdmitsEncodedContentWithinLimits proves the transport limit
// accounts for protobuf JSON's worst-case string escaping and bytes-field
// base64 expansion instead of rejecting valid content at its documented caps.
func TestJSONBodyLimitAdmitsEncodedContentWithinLimits(t *testing.T) {
	handler := New(Config{}, nil, nil)
	payload, err := json.Marshal(&v1.SendMessageRequest{
		ThreadId: "thread-1",
		Messages: []*v1.Message{{
			Id:      "message-1",
			Role:    "user",
			Content: strings.Repeat("<", 2<<20),
		}},
		DevFiles: []*v1.DevFile{{
			Name:    "input.bin",
			Content: make([]byte, 10<<20),
		}},
	})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost,
		v1connect.ThreadServiceSendMessageProcedure, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	// No credential is supplied. Reaching authentication with Unauthenticated,
	// rather than a transport 413, proves the encoded body was admitted.
	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d (encoded body %d bytes)", resp.Code, http.StatusUnauthorized, len(payload))
	}
}

// TestRequestBodyLimitSaturatesWithoutOverflow proves an extreme operator cap
// cannot wrap the transport allowance negative and turn into a deny-all server.
func TestRequestBodyLimitSaturatesWithoutOverflow(t *testing.T) {
	maxInt64 := int64(^uint64(0) >> 1)
	if got := requestBodyLimit(maxInt64); got != maxInt64 {
		t.Fatalf("requestBodyLimit(MaxInt64) = %d, want saturation at %d", got, maxInt64)
	}
}

// TestConnectReadLimitCoversGzipUnaryAndStreaming proves a compressed body that
// fits the wire cap cannot expand into an unbounded decoded Connect message.
func TestConnectReadLimitCoversGzipUnaryAndStreaming(t *testing.T) {
	for _, tc := range []struct {
		name      string
		path      string
		message   any
		streaming bool
	}{
		{
			name: "unary",
			path: v1connect.ThreadServiceSendMessageProcedure,
			message: &v1.SendMessageRequest{
				ThreadId: "thread-1",
				DevFiles: []*v1.DevFile{{Name: "input.bin", Content: make([]byte, 16<<20)}},
			},
		},
		{
			name:      "streaming",
			path:      v1connect.RunServiceWatchRunProcedure,
			message:   &v1.WatchRunRequest{RunId: strings.Repeat("a", 16<<20)},
			streaming: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := json.Marshal(tc.message)
			if err != nil {
				t.Fatalf("marshal request: %v", err)
			}
			var compressed bytes.Buffer
			writer := gzip.NewWriter(&compressed)
			if _, err := writer.Write(payload); err != nil {
				t.Fatalf("compress request: %v", err)
			}
			if err := writer.Close(); err != nil {
				t.Fatalf("finish compressed request: %v", err)
			}
			if compressed.Len() >= 1<<20 {
				t.Fatalf("compressed test request is %d bytes, want below 1 MiB", compressed.Len())
			}

			body := compressed.Bytes()
			contentType := "application/json"
			if tc.streaming {
				length := make([]byte, 4)
				lengthBytes := big.NewInt(int64(compressed.Len())).Bytes()
				copy(length[4-len(lengthBytes):], lengthBytes)
				envelope := []byte{1}
				envelope = append(envelope, length...)
				body = append(envelope, body...)
				contentType = "application/connect+json"
			}

			handler := New(Config{MaxDevFileBytes: 1}, nil, nil)
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost,
				tc.path, bytes.NewReader(body))
			req.Header.Set("Content-Type", contentType)
			if tc.streaming {
				req.Header.Set("Connect-Content-Encoding", "gzip")
			} else {
				req.Header.Set("Content-Encoding", "gzip")
			}
			resp := httptest.NewRecorder()
			handler.ServeHTTP(resp, req)
			if tc.streaming {
				if resp.Code != http.StatusOK {
					t.Fatalf("streaming HTTP status = %d, want %d", resp.Code, http.StatusOK)
				}
				if !strings.Contains(resp.Body.String(), "resource_exhausted") {
					t.Fatalf("streaming response code is not resource_exhausted: %s", resp.Body.String())
				}
			} else if resp.Code != http.StatusTooManyRequests {
				t.Fatalf("status = %d, want %d for decoded read limit", resp.Code, http.StatusTooManyRequests)
			}
		})
	}
}
