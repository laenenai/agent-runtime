package proto_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/keyring/keymanager/local"

	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// testKey mints one DEK and its wrapped record without a container.
func testKey(t *testing.T) (*proto.ThreadKey, keyring.DEK) {
	t.Helper()
	km, err := local.Open(context.Background(), local.Config{
		RootKey: []byte("proto-workspace-root-key-0000000001"),
		Store:   local.NewMemKEKStore(),
	})
	if err != nil {
		t.Fatalf("key manager: %v", err)
	}
	t.Cleanup(func() { _ = km.Close() })
	dek, wrapped, err := km.GenerateDEK(context.Background(), "agent-runtime-t1", "th1")
	if err != nil {
		t.Fatalf("generate DEK: %v", err)
	}
	return proto.NewThreadKey(dek, wrapped), dek
}

// TestThreadKeyRoundTrip proves the wire encoding carries the key and the
// message decoders restore it.
func TestThreadKeyRoundTrip(t *testing.T) {
	t.Parallel()
	key, dek := testKey(t)

	cm := proto.CreateMsg{
		SessionID:    "s1",
		TenantKey:    tenancy.KeyFor("https://issuer.test", "t1"),
		Thread:       "th1",
		AwakeableID:  "aw1",
		WorkspaceKey: key,
	}
	body, err := proto.EncodeCreateMsg(cm)
	if err != nil {
		t.Fatalf("encode create: %v", err)
	}
	got, err := proto.DecodeCreateMsg(body)
	if err != nil {
		t.Fatalf("decode create: %v", err)
	}
	if got.WorkspaceKey == nil {
		t.Fatal("decoded create message carries no workspace key")
	}
	gotDEK, ok := got.WorkspaceKey.DEK()
	if !ok || !gotDEK.Equal(dek) {
		t.Fatal("decoded create message carries the wrong DEK")
	}

	cmd := proto.Command{JobID: "j1", SessionID: "s1", Thread: "th1", Op: proto.OpArchive, WorkspaceKey: key}
	cmdBody, err := proto.EncodeCommand(cmd)
	if err != nil {
		t.Fatalf("encode command: %v", err)
	}
	gotCmd, err := proto.DecodeCommand(cmdBody)
	if err != nil {
		t.Fatalf("decode command: %v", err)
	}
	gotDEK, ok = gotCmd.WorkspaceKey.DEK()
	if !ok || !gotDEK.Equal(dek) {
		t.Fatal("decoded command carries the wrong DEK")
	}
}

// TestThreadKeyNeverRenders is the convention's NoSecretLeaksInAnyRendering
// applied to the type that carries the workspace key: every accidental
// rendering is the placeholder, and an ordinary json.Marshal of a message does
// not include the key at all.
func TestThreadKeyNeverRenders(t *testing.T) {
	t.Parallel()
	key, dek := testKey(t)

	encodings := []string{
		string(dek.Bytes()),
		hex.EncodeToString(dek.Bytes()),
		base64.StdEncoding.EncodeToString(dek.Bytes()),
		base64.RawURLEncoding.EncodeToString(dek.Bytes()),
	}
	forbidden := func(t *testing.T, what, got string) {
		t.Helper()
		for _, encoding := range encodings {
			if strings.Contains(got, encoding) {
				t.Fatalf("%s rendered the DEK: %q", what, got)
			}
		}
	}

	renderings := map[string]string{
		"%v":  fmt.Sprintf("%v", *key),
		"%+v": fmt.Sprintf("%+v", *key),
		"%#v": fmt.Sprintf("%#v", *key),
		"%s":  fmt.Sprintf("%s", *key),
		"%q":  fmt.Sprintf("%q", *key),
		"%d":  fmt.Sprintf("%d", *key),
		"%x":  fmt.Sprintf("%x", *key),
	}
	for verb, got := range renderings {
		forbidden(t, verb, got)
	}
	if got := key.String(); got != "proto.ThreadKey(redacted)" {
		t.Errorf("String = %q, want the placeholder", got)
	}

	js, err := json.Marshal(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	forbidden(t, "json.Marshal(ThreadKey)", string(js))

	// A whole message marshalled for a log line or an event must not carry
	// the key: the wire encoding is a separate, explicit path.
	cm := proto.CreateMsg{SessionID: "s1", TenantKey: tenancy.KeyFor("https://issuer.test", "t1"), Thread: "th1", AwakeableID: "aw1", WorkspaceKey: key}
	msg, err := json.Marshal(cm)
	if err != nil {
		t.Fatalf("marshal create message: %v", err)
	}
	forbidden(t, "json.Marshal(CreateMsg)", string(msg))
	if strings.Contains(string(msg), "workspace_key") {
		t.Errorf("json.Marshal(CreateMsg) included the workspace key: %s", msg)
	}

	for _, tc := range []struct {
		name    string
		handler func(io.Writer) slog.Handler
	}{
		{"text", func(w io.Writer) slog.Handler { return slog.NewTextHandler(w, nil) }},
		{"json", func(w io.Writer) slog.Handler { return slog.NewJSONHandler(w, nil) }},
	} {
		var buf bytes.Buffer
		logger := slog.New(tc.handler(&buf))
		logger.Info("workspace", "key", key, "message", cm)
		forbidden(t, "slog "+tc.name, buf.String())
	}
}

// TestDecodeCreateMsgRefusesMalformedKey proves a forged or truncated record
// fails closed, with an error that names no material.
func TestDecodeCreateMsgRefusesMalformedKey(t *testing.T) {
	t.Parallel()
	key, dek := testKey(t)
	cm := proto.CreateMsg{SessionID: "s1", TenantKey: tenancy.KeyFor("https://issuer.test", "t1"), Thread: "th1", AwakeableID: "aw1", WorkspaceKey: key}
	body, err := proto.EncodeCreateMsg(cm)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	var wire map[string]any
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	keyWire := wire["workspace_key"].(map[string]any)
	keyWire["wrapped"] = "not base64!"
	broken, err := json.Marshal(wire)
	if err != nil {
		t.Fatalf("marshal broken: %v", err)
	}
	_, err = proto.DecodeCreateMsg(broken)
	if err == nil {
		t.Fatal("a malformed wrapped record was accepted")
	}
	for _, encoding := range []string{
		hex.EncodeToString(dek.Bytes()),
		base64.RawURLEncoding.EncodeToString(dek.Bytes()),
	} {
		if strings.Contains(err.Error(), encoding) {
			t.Fatalf("decode error rendered the DEK: %v", err)
		}
	}
}
