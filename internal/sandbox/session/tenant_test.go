package session

import (
	"encoding/json"
	"testing"

	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// TestCreateMsgCarriesTenantKey pins the create message's tenant field: it
// carries the tenant key, not the raw tenant id, and the node refuses a value
// that is not a well-formed key. Decoding is the node's first step, and
// tenancy.ParseKey (through Key's JSON method) is where a malformed value is
// refused.
func TestCreateMsgCarriesTenantKey(t *testing.T) {
	t.Parallel()
	key := tenancy.KeyFor("https://a", "t1")
	cm := proto.CreateMsg{
		SessionID:   "s1",
		TenantKey:   key,
		Thread:      "th1",
		AwakeableID: "aw1",
	}

	body, err := proto.EncodeCreateMsg(cm)
	if err != nil {
		t.Fatalf("encode create message: %v", err)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatalf("decode create message envelope: %v", err)
	}
	if _, ok := wire["tenant"]; ok {
		t.Error("create message still carries a raw tenant field")
	}
	raw, ok := wire["tenant_key"]
	if !ok {
		t.Fatal("create message carries no tenant_key field")
	}
	var got string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("decode tenant_key: %v", err)
	}
	if got != key.String() {
		t.Errorf("tenant_key = %q, want the tenant key %q", got, key.String())
	}
	if got == "t1" {
		t.Error("tenant_key carries the raw tenant id")
	}

	decoded, err := proto.DecodeCreateMsg(body)
	if err != nil {
		t.Fatalf("decode create message: %v", err)
	}
	if decoded.TenantKey != key {
		t.Errorf("decoded TenantKey = %q, want %q", decoded.TenantKey, key)
	}

	// A value that is not a well-formed key is refused, never used as an
	// address. These are the forms a wire message could carry.
	for _, bad := range []string{`"t1"`, `"tn_XYZ"`, `""`, `"../t1"`, `"tn_0123456789abcdef0123456789abcdef\n"`} {
		message := []byte(`{"session_id":"s1","tenant_key":` + bad + `,"thread":"th1","awakeable_id":"aw1"}`)
		if _, err := proto.DecodeCreateMsg(message); err == nil {
			t.Errorf("create message with tenant_key %s was accepted", bad)
		}
	}
}
