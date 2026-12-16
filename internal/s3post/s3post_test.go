package s3post_test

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

// TestPresignGetAgainstSeaweed proves the presigned GET is one the storage
// itself accepts: the object is uploaded with the testenv credential, the URL
// fetches it without any credential header, and a URL whose signing instant is
// too old is refused.
func TestPresignGetAgainstSeaweed(t *testing.T) {
	sw := testenv.StartSeaweedFS(t)

	cfg := s3post.Config{
		Endpoint:  sw.S3URL,
		Bucket:    sw.Bucket,
		AccessKey: sw.AccessKey,
		SecretKey: sw.SecretKey,
	}

	const key = "inputs/th1/a.txt"
	body := []byte("presigned GET body")
	policy, err := s3post.Sign(cfg, "inputs/th1/${filename}", 1<<20, time.Minute, time.Now())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if status, resp, err := upload(t, policy.URL, policy.Fields, "", "a.txt", body); err != nil {
		t.Fatalf("upload: %v", err)
	} else if status < 200 || status > 299 {
		t.Fatalf("upload status = %d: %s", status, resp)
	}

	t.Run("fresh URL fetches the object", func(t *testing.T) {
		link, err := s3post.PresignGet(cfg, key, 5*time.Minute, time.Now())
		if err != nil {
			t.Fatalf("PresignGet: %v", err)
		}
		status, got := get(t, link)
		if status != http.StatusOK {
			t.Fatalf("presigned GET status = %d, want 200", status)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("presigned GET body = %q, want %q", got, body)
		}
	})

	t.Run("expired URL is refused", func(t *testing.T) {
		link, err := s3post.PresignGet(cfg, key, time.Minute, time.Now().Add(-10*time.Minute))
		if err != nil {
			t.Fatalf("PresignGet: %v", err)
		}
		if status, _ := get(t, link); status != http.StatusForbidden {
			t.Fatalf("expired presigned GET status = %d, want 403", status)
		}
	})
}

// upload sends one multipart POST carrying a signed policy. An empty key keeps
// the policy's ${filename} template; S3 substitutes the file name.
func upload(t *testing.T, policyURL string, fields map[string]string, key, filename string, body []byte) (int, []byte, error) {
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
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, policyURL, &buf)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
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

// get fetches a URL without following a redirect, so a refusal is visible as
// its status code rather than a second request.
func get(t *testing.T, link string) (int, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		t.Fatalf("build GET: %v", err)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		t.Fatalf("read GET body: %v", err)
	}
	return res.StatusCode, data
}
