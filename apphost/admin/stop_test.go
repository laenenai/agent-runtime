package admin_test

import (
	"net/http"
	"strings"
	"testing"
)

func stopRequest(reason string, duration int64) map[string]any {
	return map[string]any{
		"app": "hdm", "tenant": string(tenantA), "name": string(orgName),
		"reason": reason, "duration_seconds": duration,
	}
}

func TestStopBounds(t *testing.T) {
	for _, tc := range []struct {
		name  string
		body  map[string]any
		field string
	}{
		{name: "empty reason", body: stopRequest("", 0), field: "reason"},
		{name: "201 character reason", body: stopRequest(strings.Repeat("r", 201), 0), field: "reason"},
		{name: "duration above maximum", body: stopRequest("valid", 2592001), field: "duration_seconds"},
		{name: "bad space", body: func() map[string]any {
			body := stopRequest("valid", 0)
			body["space"] = "spc_short"
			return body
		}(), field: "space"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPublishFixture(t)
			response := postJSON(t, f.handler(t), f.certificate, stopEndpoint, tc.body)
			assertResponse(t, response, http.StatusBadRequest, `{"code":"invalid_argument","field":"`+tc.field+`"}`)
		})
	}

	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{name: "200 character reason accepted", body: stopRequest(strings.Repeat("r", 200), 0)},
		{name: "maximum duration accepted", body: stopRequest("valid", 2592000)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPublishFixture(t)
			response := postJSON(t, f.handler(t), f.certificate, stopEndpoint, tc.body)
			assertResponse(t, response, http.StatusOK, `{"seq":1}`)
		})
	}
}

func TestStopSeqIncreases(t *testing.T) {
	f := newPublishFixture(t)
	handler := f.handler(t)
	steps := []struct {
		path string
		body map[string]any
		want string
	}{
		{path: stopEndpoint, body: stopRequest("first", 0), want: `{"seq":1}`},
		{path: resumeEndpoint, body: map[string]any{"app": "hdm", "tenant": string(tenantA), "name": string(orgName)}, want: `{"seq":2}`},
		{path: stopEndpoint, body: stopRequest("second", 0), want: `{"seq":3}`},
	}
	for i, step := range steps {
		response := postJSON(t, handler, f.certificate, step.path, step.body)
		assertResponse(t, response, http.StatusOK, step.want)
		if response.status != http.StatusOK {
			t.Fatalf("step %d failed", i)
		}
	}
}
