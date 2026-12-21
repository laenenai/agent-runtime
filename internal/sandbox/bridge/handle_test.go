package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
)

// fakeMsg is one stream message; it records how the bridge settled it.
type fakeMsg struct {
	jetstream.Msg
	subject   string
	data      []byte
	seq       uint64
	delivered uint64
	settled   string
	delay     time.Duration
}

func (m *fakeMsg) Subject() string { return m.subject }
func (m *fakeMsg) Data() []byte    { return m.data }
func (m *fakeMsg) Metadata() (*jetstream.MsgMetadata, error) {
	return &jetstream.MsgMetadata{Sequence: jetstream.SequencePair{Stream: m.seq}, NumDelivered: m.delivered}, nil
}
func (m *fakeMsg) Ack() error  { m.settled = "ack"; return nil }
func (m *fakeMsg) Term() error { m.settled = "term"; return nil }
func (m *fakeMsg) NakWithDelay(d time.Duration) error {
	m.settled, m.delay = "nak", d
	return nil
}

// fakeIngress answers DeliverResult with err and records the calls.
type fakeIngress struct {
	err   error
	calls []uint64
}

func (f *fakeIngress) GetAssignment(context.Context, string) (session.RelayView, error) {
	return session.RelayView{}, nil
}

func (f *fakeIngress) DeliverResult(_ context.Context, seq uint64, _ []byte, _, _ string, _ proto.Result) error {
	f.calls = append(f.calls, seq)
	return f.err
}

type lockedLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newTestBridge(ing Ingress) (*Bridge, *lockedLog) {
	var logs lockedLog
	b := New(nil, nil, ing, nil)
	b.log = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return b, &logs
}

func resultMsg(t *testing.T, r proto.Result, seq, delivered uint64) *fakeMsg {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeMsg{subject: "sandbox.results.n1.s1", data: b, seq: seq, delivered: delivered}
}

var goodResult = proto.Result{V: proto.ProtocolVersion, Kind: proto.ResultCommand, SessionID: "s1", CommandID: "c1"}

// TestBridgeSettlesByAnswer (R3 Task 16c, M3/M4): the bridge passes the
// stream sequence to the delivery, acks a delivered result, acks a stale one
// (409) at info and a refused one (422) as a security event, retries any
// other failure with a growing delay, and dead-letters it at the last
// delivery attempt.
func TestBridgeSettlesByAnswer(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		err       error
		delivered uint64
		settled   string
		log       string
		level     string
	}{
		{"delivered", nil, 1, "ack", "", ""},
		{"stale", &restatex.HTTPError{Status: http.StatusConflict}, 1, "ack", "bridge: stale sandbox result", "INFO"},
		{"refused", &restatex.HTTPError{Status: http.StatusUnprocessableEntity}, 1, "ack", "bridge: security: rejected sandbox result", "WARN"},
		{"caller refused", &restatex.HTTPError{Status: http.StatusForbidden}, 3, "nak", "caller_refused", "WARN"},
		{"unavailable", errors.New("dial"), 1, "nak", "bridge: deliver result", "WARN"},
		{"last attempt", &restatex.HTTPError{Status: 503}, maxDeliver, "term", "bridge: dead letter", "ERROR"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ing := &fakeIngress{err: c.err}
			b, logs := newTestBridge(ing)
			m := resultMsg(t, goodResult, 42, c.delivered)
			b.handle(context.Background(), m)
			if m.settled != c.settled {
				t.Fatalf("settled %q, want %q", m.settled, c.settled)
			}
			if len(ing.calls) != 1 || ing.calls[0] != 42 {
				t.Fatalf("delivery calls %v, want one with the stream sequence 42", ing.calls)
			}
			if c.log != "" && (!strings.Contains(logs.String(), c.log) || !strings.Contains(logs.String(), `"level":"`+c.level+`"`)) {
				t.Errorf("log = %s, want %q at %s", logs.String(), c.log, c.level)
			}
		})
	}
	if nakDelay(1) != time.Second || nakDelay(3) != 4*time.Second || nakDelay(40) != time.Minute {
		t.Errorf("nak delays %v %v %v, want 1s 4s 1m", nakDelay(1), nakDelay(3), nakDelay(40))
	}
}

// TestBridgeRefusesUnknownProtocolVersion (R3 Task 16c, M5): a result of
// another protocol version is terminated and never delivered.
func TestBridgeRefusesUnknownProtocolVersion(t *testing.T) {
	t.Parallel()
	for _, v := range []int{0, proto.ProtocolVersion + 1} {
		ing := &fakeIngress{}
		b, _ := newTestBridge(ing)
		r := goodResult
		r.V = v
		m := resultMsg(t, r, 7, 1)
		b.handle(context.Background(), m)
		if m.settled != "term" || len(ing.calls) != 0 {
			t.Errorf("version %d: settled %q with %d deliveries, want terminated and none", v, m.settled, len(ing.calls))
		}
	}
}

// TestRestateIngressIdempotencyKey (R3 Task 16c, M3): the production ingress
// calls SandboxGate/DeliverResult with the idempotency key
// "result:<kid>:<stream sequence>" and the bridge's caller token.
func TestRestateIngressIdempotencyKey(t *testing.T) {
	t.Parallel()
	var gotKey, gotPath, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey, gotPath, gotToken = r.Header.Get("idempotency-key"), r.URL.Path, r.Header.Get(callerauth.Header)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`null`))
	}))
	defer srv.Close()
	signer, err := callerauth.NewEphemeralSigner(callerauth.RoleBridge, "br-1")
	if err != nil {
		t.Fatal(err)
	}
	ing := RestateIngress{Ingress: &restatex.Ingress{BaseURL: srv.URL, Caller: signer}}
	raw := []byte(`{"v":1,"kind":"command","session_id":"s1","command_id":"0123456789abcdef0123456789abcdef"}`)
	if err := ing.DeliverResult(context.Background(), 42, raw, "s1", "n1", goodResult); err != nil {
		t.Fatalf("DeliverResult: %v", err)
	}
	if gotPath != "/SandboxGate/DeliverResult" || gotKey != IdempotencyKey("br-1", 42, raw) || gotToken == "" {
		t.Errorf("path %q, idempotency key %q, token present %v", gotPath, gotKey, gotToken != "")
	}
}

// TestIdempotencyKeyIsNotGuessable (R3 Task 16c, I1): the key depends on the
// raw result bytes (which carry the secret command id), the stream sequence
// and the kid, with length-prefixed fields, and none of the guessable forms
// (the sequence, the kid and the sequence) is ever produced.
func TestIdempotencyKeyIsNotGuessable(t *testing.T) {
	t.Parallel()
	raw := []byte(`{"command_id":"0123456789abcdef0123456789abcdef"}`)
	key := IdempotencyKey("br-1", 42, raw)
	if !strings.HasPrefix(key, "result:") || len(key) != len("result:")+64 {
		t.Fatalf("key %q, want result: and a SHA-256 hex", key)
	}
	for _, guess := range []string{"result:br-1:42", "result:unsigned:42", "result::42", "42", "result:42", "br-1:42"} {
		if key == guess {
			t.Fatalf("the key is the guessable %q", guess)
		}
	}
	other := []string{
		IdempotencyKey("br-1", 42, []byte(`{"command_id":"0123456789abcdef0123456789abcdee"}`)),
		IdempotencyKey("br-1", 43, raw),
		IdempotencyKey("br-2", 42, raw),
	}
	for i, o := range other {
		if o == key {
			t.Errorf("variant %d gives the same key", i)
		}
	}
	if IdempotencyKey("br-1", 42, raw) != key {
		t.Error("the key is not deterministic")
	}
}

// TestIdempotencyKeyFieldsAreLengthPrefixed (R3 Task 16c): bytes moved
// between the kid and the raw result give another key. The second pair is
// built so the plain concatenation kid ‖ BE(seq) ‖ raw is the same byte
// string for both: "a" ‖ 62 00 00 00 00 00 00 00 ‖ 2a "xyz" and
// "ab" ‖ 00 00 00 00 00 00 00 2a ‖ "xyz". Only the length prefixes tell them
// apart.
func TestIdempotencyKeyFieldsAreLengthPrefixed(t *testing.T) {
	t.Parallel()
	if IdempotencyKey("a", 42, []byte("bc")) == IdempotencyKey("ab", 42, []byte("c")) {
		t.Error(`kid "a" + raw "bc" and kid "ab" + raw "c" give the same key`)
	}
	if IdempotencyKey("a", 0x6200000000000000, []byte("\x2axyz")) == IdempotencyKey("ab", 42, []byte("xyz")) {
		t.Error("two field splits of one byte string give the same key: the fields are not length-prefixed")
	}
}
