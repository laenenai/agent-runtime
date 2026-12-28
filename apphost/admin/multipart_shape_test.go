package admin_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/admin"
	"github.com/laenenai/agent-runtime/apphost/blob"
)

func shapedMultipartBody(t *testing.T, f *publishFixture, shape string) (string, string) {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	writePart := func(name, contentType string, data []byte) {
		t.Helper()
		header := textproto.MIMEHeader{}
		header.Set("Content-Disposition", `form-data; name="`+name+`"`)
		header.Set("Content-Type", contentType)
		part, err := writer.CreatePart(header)
		if err != nil {
			t.Fatalf("create %s part: %v", name, err)
		}
		if _, err := part.Write(data); err != nil {
			t.Fatalf("write %s part: %v", name, err)
		}
	}
	meta, err := json.Marshal(f.validMeta())
	if err != nil {
		t.Fatal(err)
	}
	bundle := minimalBundle(t)
	switch shape {
	case "third part":
		writePart("meta", "application/json", meta)
		writePart("bundle", "application/gzip", bundle)
		writePart("extra", "application/octet-stream", []byte("unexpected"))
	case "wrong order":
		writePart("bundle", "application/gzip", bundle)
		writePart("meta", "application/json", meta)
	case "missing bundle":
		writePart("meta", "application/json", meta)
	default:
		t.Fatalf("unknown multipart shape %q", shape)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return body.String(), writer.FormDataContentType()
}

func TestPublishMultipartShape(t *testing.T) {
	for _, shape := range []string{"third part", "wrong order", "missing bundle"} {
		t.Run(shape, func(t *testing.T) {
			f := newPublishFixture(t)
			body, contentType := shapedMultipartBody(t, f, shape)
			response := performAdminRequest(t, f.handler(t), f.certificate, http.MethodPost, publishEndpoint, body, contentType)
			if response.status != http.StatusBadRequest {
				t.Fatalf("status = %d %q, want 400", response.status, response.body)
			}
			var errorBody admin.ErrorBody
			if err := json.Unmarshal([]byte(response.body), &errorBody); err != nil {
				t.Fatal(err)
			}
			if errorBody.Code != "invalid_argument" {
				t.Errorf("error code = %q, want invalid_argument", errorBody.Code)
			}
			assertResponseHeaders(t, response)
			versions, err := f.store.ListVersions(context.Background(), f.issuer(), tenantA, "")
			if err != nil || len(versions) != 0 {
				t.Errorf("refusal wrote versions: %d, %v", len(versions), err)
			}
			if _, err := f.blobs.Get(context.Background(), blob.KeyFor(f.issuer(), minimalHash)); !errors.Is(err, blob.ErrNotFound) {
				t.Errorf("refusal wrote a blob: %v", err)
			}
		})
	}
}
