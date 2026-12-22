package apigw_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"filippo.io/age"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agex"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/inputfetch"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestEncryptedInputDecryptedAtIntake proves the app may encrypt an uploaded
// file to the runtime's published recipient: the bytes staged in the tenant's
// workspace are the plaintext, so a run's tools never see ciphertext. A
// plaintext upload is still accepted unchanged. E-6 removed the inline dev
// file; the link the app sends is fetched with the same decrypting intake.
func TestEncryptedInputDecryptedAtIntake(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	identity, err := agex.Generate()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}

	plaintext := []byte("name,value\nalpha,1\n")
	encrypted := encryptTo(t, agex.Recipient(identity), plaintext)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(encrypted)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse input server URL: %v", err)
	}
	inputs := inputfetch.New(inputfetch.Config{
		AllowedHosts: []string{u.Hostname()},
		AllowPrivate: true,
		Identity:     identity,
	})

	f := appSendInputsFixture(t, js, inputs)
	sum := sha256.Sum256(plaintext)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = sendAppInputs(ctx, t, f, []*v1.InputFile{{
		Name: "data.csv", Url: srv.URL + "/data.csv",
		Sha256: hex.EncodeToString(sum[:]), Level: "public",
	}}, userMessages("summarise")...)
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}

	sent := f.sender.sentInput()
	if len(sent.Files) != 1 {
		t.Fatalf("files = %d, want 1", len(sent.Files))
	}
	tenantKey := tenancy.KeyFor(appSendIssuer, "t1")
	internalID := appauth.InternalThreadID(appSendIssuer, "s1")
	store, err := natsx.WorkspaceBucket(ctx, js, tenantKey, f.clients.keys)
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}
	rc, err := store.Get(ctx, tenantKey, internalID, sent.Files[0].ObjectKey)
	if err != nil {
		t.Fatalf("get staged file: %v", err)
	}
	staged, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read staged file: %v", err)
	}
	if err := rc.Close(); err != nil {
		t.Fatalf("close staged file: %v", err)
	}
	if !bytes.Equal(staged, plaintext) {
		t.Fatalf("staged content is not the decrypted plaintext")
	}
}

// TestPlaintextInputStillAccepted proves the age header is the only trigger:
// a file that does not start with it is staged byte for byte.
func TestPlaintextInputStillAccepted(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	identity, err := agex.Generate()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}

	plaintext := []byte("plain,text\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(plaintext)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse input server URL: %v", err)
	}
	inputs := inputfetch.New(inputfetch.Config{
		AllowedHosts: []string{u.Hostname()},
		AllowPrivate: true,
		Identity:     identity,
	})

	f := appSendInputsFixture(t, js, inputs)
	sum := sha256.Sum256(plaintext)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = sendAppInputs(ctx, t, f, []*v1.InputFile{{
		Name: "data.csv", Url: srv.URL + "/data.csv",
		Sha256: hex.EncodeToString(sum[:]), Level: "public",
	}}, userMessages("read it")...)
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	sent := f.sender.sentInput()
	tenantKey := tenancy.KeyFor(appSendIssuer, "t1")
	internalID := appauth.InternalThreadID(appSendIssuer, "s1")
	store, err := natsx.WorkspaceBucket(ctx, js, tenantKey, f.clients.keys)
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}
	rc, err := store.Get(ctx, tenantKey, internalID, sent.Files[0].ObjectKey)
	if err != nil {
		t.Fatalf("get staged file: %v", err)
	}
	staged, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read staged file: %v", err)
	}
	if err := rc.Close(); err != nil {
		t.Fatalf("close staged file: %v", err)
	}
	if !bytes.Equal(staged, plaintext) {
		t.Fatalf("staged content = %q, want the plaintext", staged)
	}
}

func encryptTo(t *testing.T, recipient string, plaintext []byte) []byte {
	t.Helper()
	parsed, err := age.ParseX25519Recipient(recipient) //nolint:staticcheck // X25519 is the design's recipient format (§13a).
	if err != nil {
		t.Fatalf("parse recipient: %v", err)
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, parsed)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatalf("encrypt write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("encrypt close: %v", err)
	}
	return buf.Bytes()
}
