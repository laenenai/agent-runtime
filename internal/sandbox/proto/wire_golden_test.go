package proto_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// TestWireEncodingGolden pins the exact JSON bytes of the sandbox wire
// vocabulary. Moving the envd types to internal/sandbox/wire must not change
// a single byte on the wire.
func TestWireEncodingGolden(t *testing.T) {
	t.Parallel()

	dekBytes := make([]byte, keyring.DEKSize)
	for i := range dekBytes {
		dekBytes[i] = byte(i + 1)
	}
	dek, err := keyring.DEKFrom(dekBytes)
	if err != nil {
		t.Fatalf("DEKFrom: %v", err)
	}
	wrapped := keyring.WrappedDEK{
		KEKID:      "tenant-1",
		KEKVersion: keyring.FirstKEKVersion,
		KeyID:      "thread-1",
		Format:     keyring.WrappedDEKFormatLocal,
		Ciphertext: []byte("golden-ciphertext"),
	}
	key := proto.NewThreadKey(dek, wrapped)

	create, err := proto.EncodeCreateMsg(proto.CreateMsg{
		V:            proto.ProtocolVersion,
		SessionID:    "s1",
		TenantKey:    tenancy.KeyFor("https://issuer.test", "t1"),
		Thread:       "th1",
		Image:        "base",
		CommandID:    "c1",
		IdleTimeout:  30 * time.Second,
		MaxLifetime:  time.Hour,
		ExpiresAt:    time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC),
		Files:        []proto.StageFile{{ObjectKey: "obj/1", Path: "a.txt"}},
		WorkspaceKey: key,
	})
	if err != nil {
		t.Fatalf("EncodeCreateMsg: %v", err)
	}

	command, err := proto.EncodeCommand(proto.Command{
		V:            proto.ProtocolVersion,
		JobID:        "j1",
		SessionID:    "s1",
		Thread:       "th1",
		RunID:        "r1",
		CommandID:    "c1",
		Op:           proto.OpExec,
		Exec:         &proto.ExecRequest{Lang: "bash", Code: "echo hi", TimeoutSec: 5},
		WorkspaceKey: key,
	})
	if err != nil {
		t.Fatalf("EncodeCommand: %v", err)
	}

	frame, err := json.Marshal(proto.OutputFrame{
		Stream: "stdout",
		Data:   "hello",
		Exit:   &proto.ExitInfo{Code: 0},
	})
	if err != nil {
		t.Fatalf("marshal OutputFrame: %v", err)
	}
	files, err := json.Marshal([]proto.FileInfo{{
		Path:    "a.txt",
		Size:    3,
		ModTime: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC),
	}})
	if err != nil {
		t.Fatalf("marshal FileInfo: %v", err)
	}

	result, err := json.Marshal(proto.Result{
		V:         proto.ProtocolVersion,
		Kind:      proto.ResultCommand,
		NodeID:    "n1",
		JobID:     "j1",
		SessionID: "s1",
		CommandID: "c1",
	})
	if err != nil {
		t.Fatalf("marshal Result: %v", err)
	}

	got := map[string]string{
		"result":  string(result),
		"create":  string(create),
		"command": string(command),
		"frame":   string(frame),
		"files":   string(files),
	}
	want := map[string]string{
		// The node echoes the command id it was given; it never sees an
		// awakeable id. Every message carries the protocol version
		// (R3 Task 16c).
		"result":  `{"v":1,"kind":"command","node_id":"n1","job_id":"j1","session_id":"s1","command_id":"c1"}`,
		"create":  `{"v":1,"session_id":"s1","tenant_key":"tn_97746df1b37a797ab3d8db2f126a998e","thread":"th1","image":"base","app_name":"","command_id":"c1","idle_timeout":30000000000,"max_lifetime":3600000000000,"expires_at":"2026-12-18T12:00:00Z","files":[{"object_key":"obj/1","path":"a.txt"}],"workspace_key":{"dek":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA","wrapped":"AQAAAAh0ZW5hbnQtMQAAAAEAAAAIdGhyZWFkLTEAAAAIbG9jYWwvdjEAAAARZ29sZGVuLWNpcGhlcnRleHQ"}}`,
		"command": `{"v":1,"job_id":"j1","session_id":"s1","thread":"th1","run_id":"r1","command_id":"c1","op":"exec","exec":{"lang":"bash","code":"echo hi","timeout_sec":5},"workspace_key":{"dek":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA","wrapped":"AQAAAAh0ZW5hbnQtMQAAAAEAAAAIdGhyZWFkLTEAAAAIbG9jYWwvdjEAAAARZ29sZGVuLWNpcGhlcnRleHQ"}}`,
		"frame":   `{"stream":"stdout","data":"hello","exit":{"code":0}}`,
		"files":   `[{"path":"a.txt","size":3,"mod_time":"2026-12-18T12:00:00Z"}]`,
	}
	for name, w := range want {
		if got[name] != w {
			t.Errorf("%s encoding changed:\n got: %s\nwant: %s", name, got[name], w)
		}
	}
}
