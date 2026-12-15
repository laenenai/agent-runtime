package outputgrant_test

import (
	"bytes"
	"context"
	"io"
	"mime/multipart"
	"net/http"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/s3post"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestSeaweedPostPolicyConditions is Step 0 of the output-grant design: prove
// that the storage the app names actually enforces the policy. An upload inside
// the granted prefix and under the size limit succeeds; one outside the prefix,
// one over content-length-range, or one after the policy expired is refused.
// The runtime enforces the same three itself (defence in depth), but only S3's
// answer proves the grant is a bound and not an honour system.
func TestSeaweedPostPolicyConditions(t *testing.T) {
	sw := testenv.StartSeaweedFS(t)

	cfg := s3post.Config{
		Endpoint:  sw.S3URL,
		Bucket:    sw.Bucket,
		AccessKey: sw.AccessKey,
		SecretKey: sw.SecretKey,
	}
	prefix := "dev/thread1/run1/"
	const maxBytes = 64

	post := func(t *testing.T, policy s3post.Policy, key, filename string, body []byte) int {
		t.Helper()
		status, _, err := upload(t, policy.URL, policy.Fields, key, filename, body)
		if err != nil {
			t.Fatalf("upload: %v", err)
		}
		return status
	}

	t.Run("inside the prefix and under the limit", func(t *testing.T) {
		policy, err := s3post.Sign(cfg, prefix+"${filename}", maxBytes, time.Minute, time.Now())
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		if got := post(t, policy, "", "report.txt", []byte("hello")); got < 200 || got > 299 {
			t.Fatalf("inside upload status = %d, want 2xx", got)
		}
		if got := sw.Object(t, prefix+"report.txt"); !bytes.Equal(got, []byte("hello")) {
			t.Fatalf("stored object = %q, want hello", got)
		}
	})

	t.Run("outside the prefix", func(t *testing.T) {
		policy, err := s3post.Sign(cfg, prefix+"${filename}", maxBytes, time.Minute, time.Now())
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		key := "dev/other/run/report.txt"
		if got := post(t, policy, key, "report.txt", []byte("hello")); got >= 200 && got <= 299 {
			t.Fatalf("outside-prefix upload status = %d, want refusal", got)
		}
	})

	t.Run("over content-length-range", func(t *testing.T) {
		policy, err := s3post.Sign(cfg, prefix+"${filename}", maxBytes, time.Minute, time.Now())
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		body := bytes.Repeat([]byte("x"), maxBytes+1)
		if got := post(t, policy, "", "too-big.bin", body); got >= 200 && got <= 299 {
			t.Fatalf("oversize upload status = %d, want refusal", got)
		}
	})

	t.Run("after expiry", func(t *testing.T) {
		expired := time.Now().Add(-time.Minute)
		policy, err := s3post.Sign(cfg, prefix+"${filename}", maxBytes, time.Minute, expired)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		if got := post(t, policy, "", "late.txt", []byte("hello")); got >= 200 && got <= 299 {
			t.Fatalf("expired upload status = %d, want refusal", got)
		}
	})
}

// upload sends one multipart POST with the policy's fields plus a file part.
// An empty key keeps the policy's key template; a non-empty one replaces it,
// which is how the outside-prefix case is exercised. It returns the status and
// optional response body so a caller can tell an S3 refusal from a transport
// failure.
func upload(t *testing.T, url string, fields map[string]string, key, filename string, body []byte) (int, []byte, error) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for name, value := range fields {
		if name == "key" && key != "" {
			value = key
		}
		if err := w.WriteField(name, value); err != nil {
			return 0, nil, err
		}
	}
	part, err := w.CreateFormFile("file", filename)
	if err != nil {
		return 0, nil, err
	}
	if _, err := part.Write(body); err != nil {
		return 0, nil, err
	}
	if err := w.Close(); err != nil {
		return 0, nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, &buf)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	client := &http.Client{
		// A redirect is a refusal for this test, not something to follow.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = res.Body.Close() }()
	respBody, err := io.ReadAll(io.LimitReader(res.Body, 4<<10))
	if err != nil {
		return res.StatusCode, nil, err
	}
	return res.StatusCode, respBody, nil
}
