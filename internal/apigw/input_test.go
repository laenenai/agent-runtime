package apigw_test

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"connectrpc.com/connect"
	"filippo.io/age"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agex"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestEncryptedInputDecryptedAtIntake proves the app may encrypt an uploaded
// file to the runtime's published recipient: the bytes staged in the tenant's
// workspace are the plaintext, so a run's tools never see ciphertext. A
// plaintext upload is still accepted unchanged.
func TestEncryptedInputDecryptedAtIntake(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	identity, err := agex.Generate()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	fs := &fakeSender{runID: "r1"}
	keys := testenv.Keys(t)
	c := newClients(t, apigw.Config{DevAuth: true, InputIdentity: identity, Keys: keys}, js, fs)

	plaintext := []byte("name,value\nalpha,1\n")
	encrypted := encryptTo(t, agex.Recipient(identity), plaintext)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = c.threads.SendMessage(ctx, withDev(t, connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: userMessages("summarise"),
		DevFiles: []*v1.DevFile{{Name: "data.csv", Content: encrypted}},
	}), "t1"))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}

	got := fs.snapshot()
	if len(got.in.Files) != 1 {
		t.Fatalf("files = %d, want 1", len(got.in.Files))
	}
	store, err := natsx.WorkspaceBucket(ctx, js, testTenantKey("t1"), keys)
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}
	rc, err := store.Get(ctx, testTenantKey("t1"), "s1", got.in.Files[0].ObjectKey)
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
	fs := &fakeSender{runID: "r1"}
	keys := testenv.Keys(t)
	c := newClients(t, apigw.Config{DevAuth: true, InputIdentity: identity, Keys: keys}, js, fs)

	plaintext := []byte("plain,text\n")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = c.threads.SendMessage(ctx, withDev(t, connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: userMessages("read it"),
		DevFiles: []*v1.DevFile{{Name: "data.csv", Content: plaintext}},
	}), "t1"))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	got := fs.snapshot()
	store, err := natsx.WorkspaceBucket(ctx, js, testTenantKey("t1"), keys)
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}
	rc, err := store.Get(ctx, testTenantKey("t1"), "s1", got.in.Files[0].ObjectKey)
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
