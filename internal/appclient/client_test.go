package appclient_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/laenenai/agent-runtime/internal/appclient"
)

const (
	testThread = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	testToken  = "call-token-for-the-test"
)

func TestGetThreadSettings(t *testing.T) {
	t.Parallel()

	var gotMethod, gotPath, gotQuery, gotAuth, gotContentType string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		if err := json.Unmarshal(body, &gotBody); err != nil {
			t.Errorf("decode request body: %v", err)
		}
		_, _ = w.Write([]byte(`{"settings":"signed.settings.document"}`))
	}))
	t.Cleanup(srv.Close)

	client, err := appclient.New(srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, err := client.GetThreadSettings(context.Background(), testToken, testThread)
	if err != nil {
		t.Fatalf("GetThreadSettings: %v", err)
	}
	if got != "signed.settings.document" {
		t.Fatalf("settings = %q, want the response's document", got)
	}
	if gotMethod != http.MethodPost {
		t.Fatalf("method = %q, want POST", gotMethod)
	}
	wantPath := "/kin.threads.v1.ThreadSettingsDelivery/GetThreadSettings"
	if gotPath != wantPath {
		t.Fatalf("path = %q, want %q", gotPath, wantPath)
	}
	if gotQuery != "" {
		t.Fatalf("query = %q, want none", gotQuery)
	}
	if gotAuth != "Bearer "+testToken {
		t.Fatalf("Authorization = %q, want a Bearer call token", gotAuth)
	}
	if gotContentType != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", gotContentType)
	}
	if gotBody["thread_id"] != testThread {
		t.Fatalf("body = %v, want the thread id", gotBody)
	}
}

func TestGetThreadSettingsNotFoundIsEnded(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"code":"not_found","message":"thread ended"}`))
	}))
	t.Cleanup(srv.Close)

	client, err := appclient.New(srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = client.GetThreadSettings(context.Background(), testToken, testThread)
	if !errors.Is(err, appclient.ErrThreadEnded) {
		t.Fatalf("error = %v, want ErrThreadEnded", err)
	}
}

func TestGetThreadSettingsOtherErrorIsNotEnded(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"code":"internal"}`))
	}))
	t.Cleanup(srv.Close)

	client, err := appclient.New(srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = client.GetThreadSettings(context.Background(), testToken, testThread)
	if err == nil {
		t.Fatal("GetThreadSettings succeeded on a 500 response")
	}
	if errors.Is(err, appclient.ErrThreadEnded) {
		t.Fatalf("error = %v, want a failure other than ErrThreadEnded", err)
	}
}

func TestClientRefusesPlainHTTP(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		endpoint string
		wantErr  bool
	}{
		{"public_plain_http", "http://app.example", true},
		{"public_https", "https://app.example", false},
		{"loopback_v4", "http://127.0.0.1:8080", false},
		{"loopback_v6", "http://[::1]:8080", false},
		{"loopback_name", "http://localhost:8080", false},
		{"other_scheme", "ftp://app.example", true},
		{"missing_host", "https://", true},
		{"empty", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, err := appclient.New(tc.endpoint, nil)
			if (err != nil) != tc.wantErr {
				t.Fatalf("New(%q) error = %v, wantErr %v", tc.endpoint, err, tc.wantErr)
			}
			if !tc.wantErr && client == nil {
				t.Fatalf("New(%q) returned a nil client", tc.endpoint)
			}
		})
	}
}
