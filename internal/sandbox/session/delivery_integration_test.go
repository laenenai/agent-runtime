package session_test

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/sandbox/node"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// deliveryWorld is one Restate server with SandboxSession, SandboxGate and
// the test-only signal probe and malformer, a bridge, and (unless deferred) a
// node.
type deliveryWorld struct {
	t    *testing.T
	ctx  context.Context
	ing  restatex.Ingress
	nc   *nats.Conn
	js   jetstream.JetStream
	keys keyring.KeyManager
	sid  string
}

func newWorld(t *testing.T, withNode bool, opts ...func(*session.Object)) *deliveryWorld {
	t.Helper()
	if testing.Short() {
		t.Skip("sandbox delivery test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)
	nc, js := testenv.NATS(t)
	keys := testenv.Keys(t)
	obj := &session.Object{NC: nc, JS: js, Keys: keys}
	for _, opt := range opts {
		opt(obj)
	}
	ing := testenv.RestateEndpoint(t,
		session.Definition(obj),
		gateDefinition(),
		restate.Reflect(signalProbe{}),
		restate.Reflect(malformer{}),
	)
	w := &deliveryWorld{t: t, ctx: ctx, ing: ing, nc: nc, js: js, keys: keys, sid: "s1"}
	startBridge(ctx, t, js, nc, bridgeIngress(&ing), events.NewPublisher(js))
	if withNode {
		w.startNode()
	}
	return w
}

func (w *deliveryWorld) startNode() {
	startDaemon(w.ctx, w.t, w.nc, w.js, node.Config{NodeID: "n1", Capacity: 2})
}

// newDeliveryWorld is a world with an active session on n1.
func newDeliveryWorld(t *testing.T, opts ...func(*session.Object)) *deliveryWorld {
	t.Helper()
	w := newWorld(t, true, opts...)
	if v, err := w.ensure(); err != nil || v.Status != session.StatusActive || v.NodeID != "n1" {
		t.Fatalf("Ensure = %+v, %v; want active on n1", v, err)
	}
	return w
}

func (w *deliveryWorld) ensure() (session.AssignmentView, error) {
	var v session.AssignmentView
	err := testenv.RelayCall(w.ctx, &w.ing, testenv.RelayObject, "SandboxSession", w.sid, "Ensure",
		session.EnsureRequest{TenantKey: tenancy.KeyFor("https://issuer.test", "t1"), Thread: "th1", Image: "base"}, &v)
	return v, err
}

type doResult struct {
	res proto.Result
	err error
}

// start runs one bash command through Do in the background.
func (w *deliveryWorld) start(code string) <-chan doResult {
	done := make(chan doResult, 1)
	go func() {
		var r proto.Result
		cmd := proto.Command{Op: proto.OpExec, Exec: &proto.ExecRequest{Lang: "bash", Code: code, TimeoutSec: 120}}
		err := testenv.RelayCall(w.ctx, &w.ing, testenv.RelayObject, "SandboxSession", w.sid, "Do", cmd, &r)
		done <- doResult{r, err}
	}()
	return done
}

// state reads the session's whole assignment from Restate's state table, as
// an operator (or an attacker who learnt everything) could; no handler
// answers it.
func (w *deliveryWorld) state() session.Assignment {
	w.t.Helper()
	rows := testenv.RestateQuery(w.t, w.ing, "SELECT value_utf8 FROM state WHERE service_name = 'SandboxSession' AND service_key = '"+w.sid+"' AND key = 'assignment'")
	var a session.Assignment
	if len(rows) == 1 {
		raw, _ := rows[0]["value_utf8"].(string)
		if err := json.Unmarshal([]byte(raw), &a); err != nil {
			w.t.Fatalf("decode assignment state: %v", err)
		}
	}
	return a
}

// waitPending waits until a claim or command is in flight and returns the
// state.
func (w *deliveryWorld) waitPending() session.Assignment {
	w.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if a := w.state(); a.CommandID != "" && a.Waiter != "" {
			return a
		}
		time.Sleep(100 * time.Millisecond)
	}
	w.t.Fatal("no command became pending")
	return session.Assignment{}
}

// waitIdle waits until no claim, command or queued Interrupt is in flight.
func (w *deliveryWorld) waitIdle() {
	w.t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if !w.view().Busy {
			time.Sleep(500 * time.Millisecond)
			if !w.view().Busy {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	w.t.Fatal("the session stayed busy")
}

func (w *deliveryWorld) view() session.AssignmentView {
	w.t.Helper()
	var v session.AssignmentView
	if err := testenv.RelayCall(w.ctx, &w.ing, testenv.RelayObject, "SandboxSession", w.sid, "GetAssignment", nil, &v); err != nil {
		w.t.Fatalf("GetAssignment: %v", err)
	}
	return v
}

// post sends one request to the ingress and returns its status.
func (w *deliveryWorld) post(path, body string) int {
	w.t.Helper()
	req, err := http.NewRequestWithContext(w.ctx, http.MethodPost, strings.TrimSuffix(w.ing.BaseURL, "/")+path, strings.NewReader(body))
	if err != nil {
		w.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatalf("ingress request: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

// awakeableIDFor builds the awakeable-shaped id of signal idx of an
// invocation, as anyone who learnt the invocation id can: "sign_1" + the
// invocation id's 24 bytes and a big-endian index, base64url. The decoding
// of the invocation id is checked first against a probe invocation whose own
// awakeable id is known.
func (w *deliveryWorld) awakeableIDFor(inv string, idx uint32) string {
	w.t.Helper()
	b := invocationBytes(w.t, w.reference(), inv)
	b = binary.BigEndian.AppendUint32(b, idx)
	return "sign_1" + base64.RawURLEncoding.EncodeToString(b)
}

// reference starts one probe invocation (once) and returns its ids.
func (w *deliveryWorld) reference() probeIDs {
	w.t.Helper()
	var ids probeIDs
	if err := w.ing.Call(w.ctx, "SignalProbe", "ref", "IDs", nil, &ids); err == nil && ids.Awakeable != "" {
		return ids
	}
	if err := w.ing.Send(w.ctx, "SignalProbe", "ref", "Wait", "sandbox.ref", nil); err != nil {
		w.t.Fatalf("send probe Wait: %v", err)
	}
	for i := 0; i < 300 && ids.Awakeable == ""; i++ {
		_ = w.ing.Call(w.ctx, "SignalProbe", "ref", "IDs", nil, &ids)
		time.Sleep(50 * time.Millisecond)
	}
	if ids.Awakeable == "" {
		w.t.Fatal("probe invocation not visible")
	}
	return ids
}

// invocationBytes decodes an invocation id ("inv_1" + 33 base62 digits for
// the 8-byte partition key and the 16-byte uuid) to the 24 bytes an
// awakeable id carries. The exact encoding is not documented, so it tries the
// plausible ones (base62 alphabets, digits most or least significant first,
// the two parts in either order, each part's bytes big- or little-endian) and
// keeps the one that reproduces the reference invocation's awakeable prefix.
// Restate 1.8.1 matches "0-9a-zA-Z", most significant digit first, partition
// key first, each part little-endian.
func invocationBytes(t *testing.T, ref probeIDs, inv string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(ref.Awakeable, "sign_1"))
	if err != nil || len(raw) != 28 {
		t.Fatalf("reference awakeable id shape: %d bytes", len(raw))
	}
	want := string(raw[:24])
	for _, enc := range invocationEncodings() {
		if got, ok := enc(ref.Invocation); ok && string(got) == want {
			b, ok := enc(inv)
			if !ok {
				t.Fatal("invocation id does not decode")
			}
			return b
		}
	}
	t.Fatal("no encoding reproduces the reference awakeable prefix")
	return nil
}

// invocationEncodings are the candidate decoders of an invocation id.
func invocationEncodings() []func(string) ([]byte, bool) {
	var out []func(string) ([]byte, bool)
	for _, alphabet := range []string{
		"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
		"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
	} {
		for _, lsbFirst := range []bool{false, true} {
			for _, pkFirst := range []bool{true, false} {
				for _, littleEndian := range []bool{true, false} {
					out = append(out, func(inv string) ([]byte, bool) {
						return decodeInvocation(inv, alphabet, lsbFirst, pkFirst, littleEndian)
					})
				}
			}
		}
	}
	return out
}

func decodeInvocation(inv, alphabet string, lsbFirst, pkFirst, littleEndian bool) ([]byte, bool) {
	s, ok := strings.CutPrefix(inv, "inv_1")
	if !ok || len(s) != 33 {
		return nil, false
	}
	num := func(digits string, size int) ([]byte, bool) {
		if lsbFirst {
			r := []rune(digits)
			for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
				r[i], r[j] = r[j], r[i]
			}
			digits = string(r)
		}
		n := new(big.Int)
		for _, c := range digits {
			i := strings.IndexRune(alphabet, c)
			if i < 0 {
				return nil, false
			}
			n.Mul(n, big.NewInt(62)).Add(n, big.NewInt(int64(i)))
		}
		b := n.Bytes()
		if len(b) > size {
			return nil, false
		}
		b = append(make([]byte, size-len(b)), b...)
		if littleEndian {
			for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
				b[i], b[j] = b[j], b[i]
			}
		}
		return b, true
	}
	pkDigits, idDigits := s[:11], s[11:]
	if !pkFirst {
		idDigits, pkDigits = s[:22], s[22:]
	}
	pk, ok1 := num(pkDigits, 8)
	id, ok2 := num(idDigits, 16)
	return append(pk, id...), ok1 && ok2
}

func wantGenuine(t *testing.T, done <-chan doResult, want string) {
	t.Helper()
	select {
	case d := <-done:
		if d.err != nil {
			t.Fatalf("Do: %v", d.err)
		}
		if d.res.Error != "" || d.res.Stdout != want {
			t.Fatalf("Do = stdout %q error %q, want the node's genuine %q", d.res.Stdout, d.res.Error, want)
		}
		if d.res.CommandID != "" {
			t.Fatal("Do answered the command id")
		}
	case <-time.After(120 * time.Second):
		t.Fatal("Do did not finish")
	}
}

func wantStatus(t *testing.T, err error, status int) {
	t.Helper()
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status != status {
		t.Fatalf("err = %v, want HTTP %d", err, status)
	}
}

func wantCancelled(t *testing.T, done <-chan doResult, within time.Duration) {
	t.Helper()
	select {
	case d := <-done:
		if d.err != nil || d.res.Error != session.CancelSignal {
			t.Fatalf("Do = %+v, %v; want %q", d.res, d.err, session.CancelSignal)
		}
	case <-time.After(within):
		t.Fatal("the command was not cancelled")
	}
}

// TestSandboxSessionHasNoPublicRead (R3 Task 16c, I1): the ingress refuses
// SandboxSession/GetAssignment; SandboxGate/GetAssignment refuses an unsigned
// call and every caller but the bridge, and answers the bridge only the node,
// the status and the tenant key.
func TestSandboxSessionHasNoPublicRead(t *testing.T) {
	w := newDeliveryWorld(t)
	var raw json.RawMessage
	err := signedAs(&w.ing, "").Call(w.ctx, "SandboxSession", w.sid, "GetAssignment", nil, &raw)
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status/100 != 4 {
		t.Fatalf("SandboxSession/GetAssignment through the ingress = %v, want a 4xx", err)
	}
	for _, role := range []callerauth.Role{"", callerauth.RoleAPIGW, callerauth.RoleRuntimeInternal} {
		_, err = session.CallGetAssignment(w.ctx, signedAs(&w.ing, role), w.sid)
		wantStatus(t, err, http.StatusForbidden)
	}

	if err := signedAs(&w.ing, callerauth.RoleBridge).Call(w.ctx, session.GateServiceName, "", "GetAssignment",
		session.GateSession{SessionID: w.sid}, &raw); err != nil {
		t.Fatalf("bridge GetAssignment: %v", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for k := range fields {
		if k != "tenant_key" && k != "node_id" && k != "status" {
			t.Errorf("the relay view carries %q", k)
		}
	}
	if len(fields) != 3 {
		t.Errorf("the relay view has %d fields, want node_id, status and tenant_key", len(fields))
	}
}

// TestForgedWakesFlood (R3 Task 16c): while a command runs, every forged
// wake an ingress caller who knows the waiting invocation id and the
// command's signal names could send (resolves and rejects at every
// awakeable-shaped index 0 and 2..120, by name and by id on every plausible
// path, with JSON, a JSON string, non-JSON and a wrong-shaped object) does
// nothing: the genuine result still arrives, and StopCommand still stops a
// second command. (Index 1 is Restate's cancel signal: see
// TestCancelledDoLeavesCleanSession.)
func TestForgedWakesFlood(t *testing.T) {
	w := newDeliveryWorld(t)
	done := w.start("sleep 15; echo genuine")
	a := w.waitPending()

	bodies := []string{
		`"forged"`, `forged`, `{"key":5}`,
		`{"kind":"command","session_id":"s1","command_id":"` + a.CommandID + `","stdout":"forged\n","exit":{"code":0}}`,
	}
	var paths []string
	inv := url.PathEscape(a.Waiter)
	for idx := uint32(0); idx <= 120; idx++ {
		if idx == 1 {
			continue
		}
		id := url.PathEscape(w.awakeableIDFor(a.Waiter, idx))
		paths = append(paths, "/restate/awakeables/"+id+"/resolve", "/restate/awakeables/"+id+"/reject")
	}
	for _, name := range []string{"sandbox.result." + a.CommandID, "sandbox.cancel." + a.CommandID} {
		nm := url.PathEscape(name)
		for _, verb := range []string{"resolve", "reject"} {
			paths = append(paths,
				"/restate/awakeables/"+nm+"/"+verb,
				"/restate/awakeables/"+inv+"/"+nm+"/"+verb,
				"/restate/signals/"+inv+"/"+nm+"/"+verb,
				"/restate/invocation/"+inv+"/signals/"+nm+"/"+verb,
				"/restate/invocations/"+inv+"/signals/"+nm+"/"+verb,
			)
		}
	}
	forged := 0
	for _, p := range paths {
		for _, body := range bodies {
			w.post(p, body)
			forged++
		}
	}
	if forged < 100 {
		t.Fatalf("only %d forged wakes", forged)
	}
	t.Logf("sent %d forged wakes", forged)
	wantGenuine(t, done, "genuine\n")

	second := w.start("sleep 100; echo late")
	w.waitPending()
	if err := session.CallStopCommand(w.ctx, signedAs(&w.ing, callerauth.RoleRuntimeInternal), w.sid); err != nil {
		t.Fatalf("StopCommand: %v", err)
	}
	wantCancelled(t, second, 30*time.Second)
}

// TestSquattedIdempotencyKeysDoNotBlockDelivery (R3 Task 16c, I1): an
// unsigned caller pre-sends SandboxGate/DeliverResult under every guessable
// idempotency key for the next stream sequences (the old "result:<kid>:<seq>"
// and its variants), so Restate caches a 403 under each. The genuine result
// is still delivered: its key is a hash over the raw result, which carries
// the secret command id.
func TestSquattedIdempotencyKeysDoNotBlockDelivery(t *testing.T) {
	w := newDeliveryWorld(t)
	stream, err := w.js.Stream(w.ctx, natsx.StreamSandboxResults)
	if err != nil {
		t.Fatalf("results stream: %v", err)
	}
	info, err := stream.Info(w.ctx)
	if err != nil {
		t.Fatalf("results stream info: %v", err)
	}
	unsigned := signedAs(&w.ing, "")
	forged := proto.Result{V: proto.ProtocolVersion, Kind: proto.ResultCommand, NodeID: "n1", SessionID: w.sid, Stdout: "forged\n"}
	kid := callerauthtest.Signer(callerauth.RoleBridge).KeyID()
	for seq := info.State.LastSeq + 1; seq <= info.State.LastSeq+6; seq++ {
		n := strconv.FormatUint(seq, 10)
		for _, key := range []string{"result:" + kid + ":" + n, "result:unsigned:" + n, "result::" + n, "result:" + n, n} {
			err := session.CallDeliverResult(w.ctx, unsigned, key, w.sid, "n1", forged)
			wantStatus(t, err, http.StatusForbidden)
		}
	}
	wantGenuine(t, w.start("sleep 1; echo genuine"), "genuine\n")
}

// otherKeyResult is a GateResult whose caller token names another session.
type otherKeyResult struct {
	session.GateResult
	key string
}

func (o otherKeyResult) CallerKey() string { return o.key }

// TestGateRefusesForgedResults (R3 Task 16c): SandboxGate/DeliverResult
// refuses an unsigned call, a caller other than the bridge and a token for
// another session (403), a node the session is not on (422) and a wrong
// command id (409, stale), and none of them completes the command. A node
// result with a wrong command id or from another node's subject, through the
// real bridge, is refused too. The node's genuine result then completes it.
func TestGateRefusesForgedResults(t *testing.T) {
	w := newDeliveryWorld(t)
	done := w.start("sleep 8; echo genuine")
	a := w.waitPending()
	forged := proto.Result{V: proto.ProtocolVersion, Kind: proto.ResultCommand, NodeID: "n1", SessionID: w.sid, CommandID: a.CommandID, Stdout: "forged\n", Exit: &proto.ExitInfo{}}

	for _, role := range []callerauth.Role{"", callerauth.RoleAPIGW, callerauth.RoleRuntimeInternal} {
		err := session.CallDeliverResult(w.ctx, signedAs(&w.ing, role), "", w.sid, "n1", forged)
		wantStatus(t, err, http.StatusForbidden)
	}
	err := signedAs(&w.ing, callerauth.RoleBridge).Call(w.ctx, session.GateServiceName, "", "DeliverResult",
		otherKeyResult{GateResult: session.GateResult{SessionID: w.sid, NodeID: "n1", Result: forged}, key: "s2"}, nil)
	wantStatus(t, err, http.StatusForbidden)

	bridgeSigned := signedAs(&w.ing, callerauth.RoleBridge)
	err = session.CallDeliverResult(w.ctx, bridgeSigned, "", w.sid, "n2", forged)
	wantStatus(t, err, http.StatusUnprocessableEntity)
	wrongCommand := forged
	wrongCommand.CommandID = "00000000000000000000000000000000"
	err = session.CallDeliverResult(w.ctx, bridgeSigned, "", w.sid, "n1", wrongCommand)
	wantStatus(t, err, http.StatusConflict)

	publishResult(t, w, "n1", wrongCommand)
	publishResult(t, w, "n2", forged)

	select {
	case d := <-done:
		t.Fatalf("the command completed before the node answered: %+v", d)
	case <-time.After(2 * time.Second):
	}
	wantGenuine(t, done, "genuine\n")
}

func publishResult(t *testing.T, w *deliveryWorld, nodeID string, r proto.Result) {
	t.Helper()
	body, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.js.Publish(w.ctx, proto.SubjResult(nodeID, w.sid), body); err != nil {
		t.Fatalf("publish result: %v", err)
	}
}

// TestStopCommandThroughGate (R3 Task 16c): SandboxGate/StopCommand refuses
// an unsigned call, the apigw caller and the bridge, and the command keeps
// running; from runtime-internal it cancels the running command.
func TestStopCommandThroughGate(t *testing.T) {
	w := newDeliveryWorld(t)
	done := w.start("sleep 100; echo late")
	w.waitPending()

	for _, role := range []callerauth.Role{"", callerauth.RoleAPIGW, callerauth.RoleBridge} {
		err := session.CallStopCommand(w.ctx, signedAs(&w.ing, role), w.sid)
		wantStatus(t, err, http.StatusForbidden)
	}
	select {
	case d := <-done:
		t.Fatalf("a refused stop ended the command: %+v", d)
	case <-time.After(2 * time.Second):
	}

	if err := session.CallStopCommand(w.ctx, signedAs(&w.ing, callerauth.RoleRuntimeInternal), w.sid); err != nil {
		t.Fatalf("StopCommand: %v", err)
	}
	wantCancelled(t, done, 30*time.Second)
}

// TestExpiredThroughGate (R3 Task 16c): a backstop expiry goes through
// SandboxGate/DeliverResult to the private MarkExpired. Unsigned or from
// apigw it is refused (403); naming a node the session is not on (422) or an
// earlier sandbox's claim (409, M2) it is refused; the session stays active.
// From the bridge, for the assigned node and the current claim, it marks the
// session expired.
func TestExpiredThroughGate(t *testing.T) {
	w := newDeliveryWorld(t)
	claim := w.state().ClaimID
	if claim == "" {
		t.Fatal("the active session records no claim")
	}
	tenant := tenancy.KeyFor("https://issuer.test", "t1")
	live, err := natsx.StagingClaimLive(w.ctx, w.js, tenant, "th1", claim)
	if err != nil || !live {
		t.Fatalf("active claim staging liveness = %v, %v; want live", live, err)
	}
	expired := proto.Result{V: proto.ProtocolVersion, Kind: proto.ResultExpired, NodeID: "n1", SessionID: w.sid, CommandID: claim}

	for _, role := range []callerauth.Role{"", callerauth.RoleAPIGW} {
		err := session.CallDeliverResult(w.ctx, signedAs(&w.ing, role), "", w.sid, "n1", expired)
		wantStatus(t, err, http.StatusForbidden)
	}
	bridgeSigned := signedAs(&w.ing, callerauth.RoleBridge)
	err = session.CallDeliverResult(w.ctx, bridgeSigned, "", w.sid, "n2", expired)
	wantStatus(t, err, http.StatusUnprocessableEntity)
	earlier := expired
	earlier.CommandID = "11111111111111111111111111111111"
	err = session.CallDeliverResult(w.ctx, bridgeSigned, "", w.sid, "n1", earlier)
	wantStatus(t, err, http.StatusConflict)
	if v := w.view(); v.Status != session.StatusActive {
		t.Fatalf("status after forged expiries = %q, want active", v.Status)
	}
	live, err = natsx.StagingClaimLive(w.ctx, w.js, tenant, "th1", claim)
	if err != nil || !live {
		t.Fatalf("forged expiry ended staging claim: live=%v err=%v", live, err)
	}

	if err := session.CallDeliverResult(w.ctx, bridgeSigned, "", w.sid, "n1", expired); err != nil {
		t.Fatalf("genuine expiry: %v", err)
	}
	if v := w.view(); v.Status != session.StatusExpired {
		t.Fatalf("status after the genuine expiry = %q, want expired", v.Status)
	}
	live, err = natsx.StagingClaimLive(w.ctx, w.js, tenant, "th1", claim)
	if err != nil || live {
		t.Fatalf("genuine expiry left staging claim live: live=%v err=%v", live, err)
	}
}

// TestBackstopArchiveIsFencedByClaim (R3 Task 16c, M-b): a backstop expiry
// of the current claim that names its claim-fenced archive makes the next
// Ensure restore that archive (newer than the thread's workspace archive); an
// expiry of an earlier claim is refused and records nothing.
func TestBackstopArchiveIsFencedByClaim(t *testing.T) {
	w := newDeliveryWorld(t)
	run := func(code string) string {
		t.Helper()
		var r proto.Result
		cmd := proto.Command{Op: proto.OpExec, Exec: &proto.ExecRequest{Lang: "bash", Code: code}}
		if err := testenv.RelayCall(w.ctx, &w.ing, testenv.RelayObject, "SandboxSession", w.sid, "Do", cmd, &r); err != nil {
			t.Fatalf("Do: %v", err)
		}
		return r.Stdout
	}
	archive := func() {
		t.Helper()
		var res session.ArchiveResult
		if err := testenv.RelayCall(w.ctx, &w.ing, testenv.RelayObject, "SandboxSession", w.sid, "Archive", nil, &res); err != nil || res.Key == "" {
			t.Fatalf("Archive = %+v, %v", res, err)
		}
	}
	tenant := tenancy.KeyFor("https://issuer.test", "t1")
	store, err := natsx.WorkspaceBucket(w.ctx, w.js, tenant, w.keys)
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}

	run("echo backstop > f.txt")
	archive()
	claim := w.state().ClaimID
	fenced := proto.BackstopArchiveKey("th1", claim)
	rc, err := store.Get(w.ctx, tenant, "th1", "threads/th1/workspace.tar.gz")
	if err != nil {
		t.Fatalf("read the archive: %v", err)
	}
	dek, wrapped, err := store.ThreadKey(w.ctx, "th1")
	if err != nil {
		t.Fatal(err)
	}
	view, err := store.WithSessionKey("th1", claim, dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	staged, err := view.Put(w.ctx, tenant, "th1", fenced, rc)
	if err != nil {
		t.Fatalf("write the backstop archive: %v", err)
	}
	_ = rc.Close()
	run("echo newer > f.txt")
	archive()

	bridgeSigned := signedAs(&w.ing, callerauth.RoleBridge)
	expired := proto.Result{V: proto.ProtocolVersion, Kind: proto.ResultExpired, NodeID: "n1", SessionID: w.sid, CommandID: claim, ArchiveKey: fenced, Staged: staged.Staged}
	if err := session.CallDeliverResult(w.ctx, bridgeSigned, "", w.sid, "n1", expired); err != nil {
		t.Fatalf("expiry: %v", err)
	}
	if got := w.state().BackstopArchive; got != fenced {
		t.Fatalf("recorded backstop archive %q, want the claim-fenced key", got)
	}
	// The expiry was simulated: destroy the sandbox on the node, as the real
	// backstop does, so the next Ensure creates a new one.
	destroy, err := proto.EncodeCommand(proto.Command{
		V: proto.ProtocolVersion, JobID: "s1-destroy", SessionID: w.sid, Thread: "th1",
		CommandID: "deadbeefdeadbeefdeadbeefdeadbeef", Op: proto.OpDestroy,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.nc.Request(proto.SubjCmd("n1", w.sid), destroy, 5*time.Second); err != nil {
		t.Fatalf("destroy on the node: %v", err)
	}
	waitNodeIdle(t, w)
	if _, err := w.ensure(); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if out := run("cat f.txt"); out != "backstop\n" {
		t.Fatalf("restored f.txt = %q, want the backstop archive's", out)
	}
	// Restored, the fenced object is deleted: nothing is left behind.
	if _, err := store.Stat(w.ctx, tenant, "th1", fenced); !errors.Is(err, jetstream.ErrObjectNotFound) {
		t.Fatalf("the restored backstop archive is still in the bucket (stat: %v)", err)
	}

	// The earlier claim's expiry, naming its own fenced archive, is stale.
	err = session.CallDeliverResult(w.ctx, bridgeSigned, "", w.sid, "n1", expired)
	wantStatus(t, err, http.StatusConflict)
	if s := w.state(); s.Status != session.StatusActive || s.BackstopArchive != "" {
		t.Fatalf("after an earlier claim's expiry: active=%v, backstop archive recorded=%v", s.Status == session.StatusActive, s.BackstopArchive != "")
	}
}

// TestCancelledDoLeavesCleanSession (R3 Task 16c): Restate cancels a Do
// mid-wait (through the ingress's index-1 awakeable path, the known platform
// behaviour TestKnownPlatformBehaviourAwakeableIndex1Cancels pins). Do returns the
// cancellation, the session forgets the command and stays active, and the
// next command runs.
func TestCancelledDoLeavesCleanSession(t *testing.T) {
	w := newDeliveryWorld(t)
	done := w.start("sleep 4; touch late.txt")
	a := w.waitPending()
	w.post("/restate/awakeables/"+url.PathEscape(w.awakeableIDFor(a.Waiter, 1))+"/resolve", `""`)
	select {
	case d := <-done:
		if d.err == nil {
			t.Fatalf("a cancelled Do answered %+v", d.res)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the cancelled Do did not end")
	}
	if s := w.state(); s.CommandID != "" || s.Waiter != "" || s.Status != session.StatusActive {
		t.Fatalf("session after a cancelled Do: active=%v command pending=%v", s.Status == session.StatusActive, s.CommandID != "" || s.Waiter != "")
	}
	// The node job was interrupted: it never reaches its touch.
	time.Sleep(6 * time.Second)
	wantGenuine(t, w.start("test -e late.txt && echo ran || echo interrupted"), "interrupted\n")
}

// TestDoCancelledAroundPublishInterrupts (R3 Task 16c, M-a): a Restate
// cancellation that lands around Do's command publish (stood in for by a 409
// from the publish, after the node accepted the command) ends Do with the
// cancellation, leaves the session clean, and interrupts the node job.
func TestDoCancelledAroundPublishInterrupts(t *testing.T) {
	// The publish of the command that would touch late.txt answers a
	// cancellation; every other command is left alone. The decision is made
	// from the command alone, so a replay makes the same one.
	w := newDeliveryWorld(t, func(o *session.Object) {
		session.SetAfterSendForTest(o, func(cmd proto.Command, err error) error {
			if err != nil || cmd.Exec == nil || !strings.Contains(cmd.Exec.Code, "touch late.txt") {
				return err
			}
			return restate.ToTerminalError(errors.New("cancelled"), restate.WithErrorCode(http.StatusConflict))
		})
	})
	var r proto.Result
	cmd := proto.Command{Op: proto.OpExec, Exec: &proto.ExecRequest{Lang: "bash", Code: "sleep 4; touch late.txt"}}
	err := testenv.RelayCall(w.ctx, &w.ing, testenv.RelayObject, "SandboxSession", w.sid, "Do", cmd, &r)
	if err == nil {
		t.Fatalf("Do cancelled around its publish answered %+v", r)
	}
	if s := w.state(); s.CommandID != "" || s.Waiter != "" || s.Status != session.StatusActive {
		t.Fatalf("session after the cancelled publish: active=%v command pending=%v", s.Status == session.StatusActive, s.CommandID != "")
	}
	time.Sleep(6 * time.Second)
	wantGenuine(t, w.start("test -e late.txt && echo ran || echo interrupted"), "interrupted\n")
}

// TestStaleInterruptDoesNothing (R3 Task 16c, M6): an Interrupt queued for a
// command does nothing once a later command started: the Python kernel keeps
// its state. One with the current command's id restarts it.
func TestStaleInterruptDoesNothing(t *testing.T) {
	w := newDeliveryWorld(t)
	py := func(code string) string {
		t.Helper()
		var r proto.Result
		cmd := proto.Command{Op: proto.OpExec, Exec: &proto.ExecRequest{Lang: "python", Code: code}}
		if err := testenv.RelayCall(w.ctx, &w.ing, testenv.RelayObject, "SandboxSession", w.sid, "Do", cmd, &r); err != nil {
			t.Fatalf("Do: %v", err)
		}
		return r.Stdout
	}
	py("marker = 1")
	earlier := w.state().LastCommand
	py("other = 2")
	if earlier == "" || earlier == w.state().LastCommand {
		t.Fatal("the session does not record the last command")
	}
	if err := testenv.RelayCall(w.ctx, &w.ing, testenv.RelayObject, "SandboxSession", w.sid, "Interrupt",
		session.InterruptInput{CommandID: earlier}, nil); err != nil {
		t.Fatalf("Interrupt: %v", err)
	}
	if out := py("print('marker' in globals())"); !strings.Contains(out, "True") {
		t.Fatalf("a stale Interrupt restarted the kernel: %q", out)
	}
	if err := testenv.RelayCall(w.ctx, &w.ing, testenv.RelayObject, "SandboxSession", w.sid, "Interrupt",
		session.InterruptInput{CommandID: w.state().LastCommand}, nil); err != nil {
		t.Fatalf("Interrupt: %v", err)
	}
	if out := py("print('marker' in globals())"); !strings.Contains(out, "False") {
		t.Fatalf("an Interrupt for the current command kept the kernel: %q", out)
	}
}

// unavailableFinalizeKeys injects a key-manager outage after the sandbox and
// its thread key exist. Other key operations retain their real behavior.
type unavailableFinalizeKeys struct {
	keyring.KeyManager
	down *atomic.Bool
}

func (k unavailableFinalizeKeys) UnwrapDEK(ctx context.Context, wrapped keyring.WrappedDEK) (keyring.DEK, error) {
	if k.down.Load() {
		return keyring.DEK{}, errors.New("injected key-manager outage")
	}
	return k.KeyManager.UnwrapDEK(ctx, wrapped)
}

// TestDeliverResultRetriesTransientFinalizeFailure proves a key-manager outage
// is not cached as a terminal refusal: the same result and idempotency key are
// deliverable once the key manager recovers.
func TestDeliverResultRetriesTransientFinalizeFailure(t *testing.T) {
	down := &atomic.Bool{}
	w := newDeliveryWorld(t, func(o *session.Object) {
		o.Keys = unavailableFinalizeKeys{KeyManager: o.Keys, down: down}
	})
	done := w.start("sleep 30")
	a := w.waitPending()
	core, err := natsx.WorkspaceBucket(w.ctx, w.js, a.TenantKey, w.keys)
	if err != nil {
		t.Fatal(err)
	}
	dek, wrapped, err := core.ThreadKey(w.ctx, a.Thread)
	if err != nil {
		t.Fatal(err)
	}
	base, err := natsx.WorkspaceBucket(w.ctx, w.js, a.TenantKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	view, err := base.WithSessionKey(a.Thread, a.ClaimID, dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	const name = "outputs/s1/retry.log"
	info, err := view.Put(w.ctx, a.TenantKey, a.Thread, name, strings.NewReader("retried output"))
	if err != nil {
		t.Fatal(err)
	}
	result := proto.Result{
		V: proto.ProtocolVersion, Kind: proto.ResultCommand, NodeID: "n1", SessionID: w.sid,
		CommandID: a.CommandID, FullOutputKey: name, Staged: info.Staged,
	}
	caller := signedAs(&w.ing, callerauth.RoleBridge)
	down.Store(true)
	err = session.CallDeliverResult(w.ctx, caller, "transient-finalize", w.sid, "n1", result)
	if err == nil {
		t.Fatal("finalize succeeded during the injected key-manager outage")
	}
	wantStatus(t, err, http.StatusServiceUnavailable)
	if current := w.state(); current.CommandID != a.CommandID {
		t.Fatalf("transient finalize failure changed the pending command: %+v", current)
	}
	down.Store(false)
	if err := session.CallDeliverResult(w.ctx, caller, "transient-finalize", w.sid, "n1", result); err != nil {
		t.Fatalf("retry with the same idempotency key: %v", err)
	}
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("delivered command: %v", got.err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the retried result did not release the waiting command")
	}
}

// deliveryFaultJS fails the next verified workspace copies before they
// commit, at the stored-count verification of the ws stream — the unapplied
// failure the old workspace ObjectStore.Put fault simulated.
type deliveryFaultJS struct {
	jetstream.JetStream
	failCopy atomic.Int32
}

func (j *deliveryFaultJS) Stream(ctx context.Context, name string) (jetstream.Stream, error) {
	stream, err := j.JetStream.Stream(ctx, name)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(name, "OBJ_ws-") {
		return &deliveryFaultStream{Stream: stream, owner: j}, nil
	}
	return stream, nil
}

type deliveryFaultStream struct {
	jetstream.Stream
	owner *deliveryFaultJS
}

// Info is the stored-count verification of a verified copy: failing it
// refuses the copy before its meta commits, so nothing about the object
// changes for a retry.
func (s *deliveryFaultStream) Info(ctx context.Context, opts ...jetstream.StreamInfoOpt) (*jetstream.StreamInfo, error) {
	if s.owner.failCopy.Add(-1) >= 0 {
		return nil, errors.New("injected unapplied workspace copy failure")
	}
	return s.Stream.Info(ctx, opts...)
}

func TestDeliverResultRetriesAfterPutAtExactQuota(t *testing.T) {
	t.Setenv("STAGING_MAX_BYTES", "1048576")
	t.Setenv("STAGING_MAX_OBJECTS", "1")
	faults := &deliveryFaultJS{}
	w := newDeliveryWorld(t, func(o *session.Object) {
		faults.JetStream = o.JS
		o.JS = faults
	})
	done := w.start("sleep 30")
	a := w.waitPending()
	core, err := natsx.WorkspaceBucket(w.ctx, w.js, a.TenantKey, w.keys)
	if err != nil {
		t.Fatal(err)
	}
	dek, wrapped, err := core.ThreadKey(w.ctx, a.Thread)
	if err != nil {
		t.Fatal(err)
	}
	base, err := natsx.WorkspaceBucket(w.ctx, w.js, a.TenantKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	view, err := base.WithSessionKey(a.Thread, a.ClaimID, dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	const name = "outputs/s1/metadata-retry.log"
	info, err := view.Put(w.ctx, a.TenantKey, a.Thread, name, strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	result := proto.Result{
		V: proto.ProtocolVersion, Kind: proto.ResultCommand, NodeID: "n1", SessionID: w.sid,
		CommandID: a.CommandID, FullOutputKey: name, Staged: info.Staged,
	}
	caller := signedAs(&w.ing, callerauth.RoleBridge)
	faults.failCopy.Store(2) // defeat both the keyed call and its immediate fallback
	err = session.CallDeliverResult(w.ctx, caller, "metadata-retry", w.sid, "n1", result)
	wantStatus(t, err, http.StatusServiceUnavailable)
	if err := session.CallDeliverResult(w.ctx, caller, "metadata-retry", w.sid, "n1", result); err != nil {
		t.Fatalf("same-key retry after retained staging: %v", err)
	}
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("delivered command: %v", got.err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the retried result did not release the waiting command")
	}
}

// crashFinalizeJS simulates one runtime crash in the window after the staged
// finalize's verified copy committed and before the staged chunks were
// purged: the first post-commit read of the copied object arms the crash and
// fails, and from then on every workspace object read fails until the owner
// disarms it, as a restarted process would. Exactly one crash is injected,
// so a republishing retry cannot pass as a second crash.
type crashFinalizeJS struct {
	jetstream.JetStream
	crashed  atomic.Bool
	injected atomic.Bool
}

func (j *crashFinalizeJS) CreateOrUpdateObjectStore(ctx context.Context, cfg jetstream.ObjectStoreConfig) (jetstream.ObjectStore, error) {
	store, err := j.JetStream.CreateOrUpdateObjectStore(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(cfg.Bucket, "ws-") {
		return store, nil
	}
	return &crashFinalizeStore{ObjectStore: store, owner: j}, nil
}

type crashFinalizeStore struct {
	jetstream.ObjectStore
	owner *crashFinalizeJS
}

// GetInfo arms the crash at the first post-commit read of the finalized
// output: the copy has landed (the read finds it), and the crash tears the
// process down before the staged chunks are purged. Reads that find nothing
// — the pre-copy looks of the same finalize — pass through, so the crash
// window is exactly the one between the copy's commit and the staged
// cleanup. The thread-key marker's reads never arm it.
func (s *crashFinalizeStore) GetInfo(ctx context.Context, name string, opts ...jetstream.GetObjectInfoOpt) (*jetstream.ObjectInfo, error) {
	if s.owner.crashed.Load() {
		return nil, errors.New("injected crash after the workspace finalize copy")
	}
	info, err := s.ObjectStore.GetInfo(ctx, name, opts...)
	if err == nil && strings.HasPrefix(name, "outputs/") && s.owner.injected.CompareAndSwap(false, true) {
		s.owner.crashed.Store(true)
		return nil, errors.New("injected crash after the workspace finalize copy")
	}
	return info, err
}

// liveVersions counts the reader-visible records an object store holds under
// one name: the rollup metadata subject keeps one, and a second finalize Put
// of the same name must never appear.
func liveVersions(ctx context.Context, t *testing.T, store jetstream.ObjectStore, name string) int {
	t.Helper()
	infos, err := store.List(ctx)
	if err != nil && !errors.Is(err, jetstream.ErrNoObjectsFound) {
		t.Fatalf("List workspace objects: %v", err)
	}
	live := 0
	for _, info := range infos {
		if info.Name == name {
			live++
		}
	}
	return live
}

func readDeliveryValue(ctx context.Context, t *testing.T, store *natsx.SealedStore, tenant tenancy.Key, thread, name, want string) {
	t.Helper()
	rc, err := store.Get(ctx, tenant, thread, name)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	if err == nil {
		err = rc.Close()
	}
	if err != nil || string(got) != want {
		t.Fatalf("read workspace object = %q, %v; want %q", got, err, want)
	}
}

// wsMetaSequence reads the stream sequence of the object name's current meta
// record, so a test can prove no second copy committed.
func wsMetaSequence(ctx context.Context, t *testing.T, js jetstream.JetStream, tenant tenancy.Key, name string) uint64 {
	t.Helper()
	stream, err := js.Stream(ctx, "OBJ_ws-"+tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	subject := "$O.ws-" + tenant.String() + ".M." + base64.URLEncoding.EncodeToString([]byte(name))
	m, err := stream.GetLastMsgForSubject(ctx, subject)
	if err != nil {
		t.Fatalf("read the workspace meta record of %s: %v", name, err)
	}
	return m.Sequence
}

// TestDeliverResultSurvivesCrashAfterFinalizePut pins the crash window between
// the verified workspace copy of a staged finalize and the staged chunk purge. The crash
// leaves exactly one visible workspace version and complete reads; a retry of
// the same DeliverResult converges with no second copy, no second quota slot
// (the per-claim object bound is 1) and the staging purged.
func TestDeliverResultSurvivesCrashAfterFinalizePut(t *testing.T) {
	t.Setenv("STAGING_MAX_BYTES", "1048576")
	t.Setenv("STAGING_MAX_OBJECTS", "1")
	faults := &crashFinalizeJS{}
	w := newDeliveryWorld(t, func(o *session.Object) {
		faults.JetStream = o.JS
		o.JS = faults
	})
	done := w.start("sleep 30")
	a := w.waitPending()
	core, err := natsx.WorkspaceBucket(w.ctx, w.js, a.TenantKey, w.keys)
	if err != nil {
		t.Fatal(err)
	}
	dek, wrapped, err := core.ThreadKey(w.ctx, a.Thread)
	if err != nil {
		t.Fatal(err)
	}
	base, err := natsx.WorkspaceBucket(w.ctx, w.js, a.TenantKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	view, err := base.WithSessionKey(a.Thread, a.ClaimID, dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	const name = "outputs/s1/crash-window.log"
	const payload = "crashed output"
	info, err := view.Put(w.ctx, a.TenantKey, a.Thread, name, strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	stagedID := strings.Split(info.Staged.Staging, "/")[2]
	result := proto.Result{
		V: proto.ProtocolVersion, Kind: proto.ResultCommand, NodeID: "n1", SessionID: w.sid,
		CommandID: a.CommandID, FullOutputKey: name, Staged: info.Staged,
	}
	caller := signedAs(&w.ing, callerauth.RoleBridge)
	err = session.CallDeliverResult(w.ctx, caller, "crash-window", w.sid, "n1", result)
	if err == nil {
		t.Fatal("delivery survived the injected crash after the workspace Put")
	}
	wantStatus(t, err, http.StatusServiceUnavailable)
	if current := w.state(); current.CommandID != a.CommandID {
		t.Fatalf("crashed finalize changed the pending command: %+v", current)
	}

	// Crash state: the acknowledged copy is the one visible workspace version
	// and decrypts completely for a reader, while the staged chunks survive.
	wsRaw, err := w.js.ObjectStore(w.ctx, "ws-"+a.TenantKey.String())
	if err != nil {
		t.Fatal(err)
	}
	crashed, err := wsRaw.GetInfo(w.ctx, name)
	if err != nil || crashed.Deleted {
		t.Fatalf("crashed finalize left no visible object: %+v, %v", crashed, err)
	}
	if live := liveVersions(w.ctx, t, wsRaw, name); live != 1 {
		t.Fatalf("visible versions after the crash = %d, want 1", live)
	}
	readDeliveryValue(w.ctx, t, core, a.TenantKey, a.Thread, name, payload)
	crashSeq := wsMetaSequence(w.ctx, t, w.js, a.TenantKey, name)
	stageStream, err := w.js.Stream(w.ctx, "OBJ_stage-"+a.TenantKey.String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stageStream.GetLastMsgForSubject(w.ctx, "$O.stage-"+a.TenantKey.String()+".C."+stagedID); err != nil {
		t.Fatalf("staged chunks did not survive the crash: %v", err)
	}

	// The restarted process redelivers the same result and the same key.
	faults.crashed.Store(false)
	if err := session.CallDeliverResult(w.ctx, caller, "crash-window", w.sid, "n1", result); err != nil {
		t.Fatalf("same-key retry after the crash window: %v", err)
	}
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("delivered command: %v", got.err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the retried result did not release the waiting command")
	}

	// Convergence: no second copy (the same NUID, meta record and chunks), no
	// leaked staging, and still exactly one complete visible version.
	if seq := wsMetaSequence(w.ctx, t, w.js, a.TenantKey, name); seq != crashSeq {
		t.Fatalf("retry republished the workspace object: meta sequence %d, want the crashed copy's %d", seq, crashSeq)
	}
	final, err := wsRaw.GetInfo(w.ctx, name)
	if err != nil || final.Deleted {
		t.Fatalf("retry lost the visible object: %+v, %v", final, err)
	}
	if final.NUID != crashed.NUID {
		t.Fatalf("retry rewrote the object: NUID %s, want the crashed copy's %s", final.NUID, crashed.NUID)
	}
	if live := liveVersions(w.ctx, t, wsRaw, name); live != 1 {
		t.Fatalf("visible versions after the retry = %d, want 1", live)
	}
	readDeliveryValue(w.ctx, t, core, a.TenantKey, a.Thread, name, payload)
	wsStream, err := w.js.Stream(w.ctx, "OBJ_ws-"+a.TenantKey.String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wsStream.GetLastMsgForSubject(w.ctx, "$O.ws-"+a.TenantKey.String()+".C."+crashed.NUID); err != nil {
		t.Fatalf("retry discarded the acknowledged copy's chunks: %v", err)
	}
	if _, err := stageStream.GetLastMsgForSubject(w.ctx, "$O.stage-"+a.TenantKey.String()+".C."+stagedID); !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatalf("staged chunks survived the retry: %v", err)
	}
}

// TestDeliverResultRejectsWrongStagedDigest proves the gate finalizes a staged
// object only after authenticating its chunks against the result's digest.
func TestDeliverResultRejectsWrongStagedDigest(t *testing.T) {
	w := newDeliveryWorld(t)
	_ = w.start("sleep 30")
	a := w.waitPending()
	tk := a.TenantKey
	core, err := natsx.WorkspaceBucket(w.ctx, w.js, tk, w.keys)
	if err != nil {
		t.Fatal(err)
	}
	dek, wrapped, err := core.ThreadKey(w.ctx, a.Thread)
	if err != nil {
		t.Fatal(err)
	}
	base, err := natsx.WorkspaceBucket(w.ctx, w.js, tk, nil)
	if err != nil {
		t.Fatal(err)
	}
	view, err := base.WithSessionKey(a.Thread, a.ClaimID, dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	const name = "outputs/s1/forged.log"
	info, err := view.Put(w.ctx, tk, a.Thread, name, strings.NewReader("forged output"))
	if err != nil {
		t.Fatal(err)
	}
	bad := *info.Staged
	bad.Digest = "SHA-256=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	forged := proto.Result{
		V: proto.ProtocolVersion, Kind: proto.ResultCommand, NodeID: "n1", SessionID: w.sid,
		CommandID: a.CommandID, FullOutputKey: name, Staged: &bad,
	}
	caller := signedAs(&w.ing, callerauth.RoleBridge)
	err = session.CallDeliverResult(w.ctx, caller, "wrong-digest", w.sid, "n1", forged)
	wantStatus(t, err, http.StatusUnprocessableEntity)
	// A terminal integrity refusal is stable under the same idempotency key.
	err = session.CallDeliverResult(w.ctx, caller, "wrong-digest", w.sid, "n1", forged)
	wantStatus(t, err, http.StatusUnprocessableEntity)
	raw, err := w.js.ObjectStore(w.ctx, "ws-"+tk.String())
	if err != nil {
		t.Fatal(err)
	}
	for _, object := range []string{name, bad.Staging} {
		if _, err := raw.Get(w.ctx, object); !errors.Is(err, jetstream.ErrObjectNotFound) {
			t.Fatalf("forged object %s became visible: %v", object, err)
		}
	}
}

// stagingIntentFaultJS fails the staging registry writes that record a
// pending release intent. While armed it reproduces, on the refuse path, a
// release intent that cannot be written: the full-backlog refusal and any
// other transient registry failure reach the caller the same way.
type stagingIntentFaultJS struct {
	jetstream.JetStream
	failIntent atomic.Bool
}

type stagingIntentFaultKV struct {
	jetstream.KeyValue
	owner *stagingIntentFaultJS
}

func (j *stagingIntentFaultJS) KeyValue(ctx context.Context, bucket string) (jetstream.KeyValue, error) {
	kv, err := j.JetStream.KeyValue(ctx, bucket)
	if err != nil {
		return nil, err
	}
	if bucket == natsx.KVWorkspaceStaging {
		return &stagingIntentFaultKV{KeyValue: kv, owner: j}, nil
	}
	return kv, nil
}

func (k *stagingIntentFaultKV) Put(ctx context.Context, key string, value []byte) (uint64, error) {
	if k.owner.failIntent.Load() && strings.HasPrefix(key, "pending") {
		return 0, errors.New("injected staging release intent failure")
	}
	return k.KeyValue.Put(ctx, key, value)
}

// TestDeliverResultRetriesRefusedFinalizeUntilIntentRecorded pins the gate
// behavior of a digest refusal whose release intent cannot be written: the
// delivery answers a retryable 503 instead of the final digest verdict —
// nothing is purged, nothing is cached — and the same idempotency key
// redelivers to the terminal 422 once the intent can be recorded, with the
// claim quota released and the staging purged.
func TestDeliverResultRetriesRefusedFinalizeUntilIntentRecorded(t *testing.T) {
	t.Setenv("STAGING_MAX_BYTES", "1048576")
	t.Setenv("STAGING_MAX_OBJECTS", "1")
	faults := &stagingIntentFaultJS{}
	w := newDeliveryWorld(t, func(o *session.Object) {
		faults.JetStream = o.JS
		o.JS = faults
	})
	_ = w.start("sleep 30")
	a := w.waitPending()
	tk := a.TenantKey
	core, err := natsx.WorkspaceBucket(w.ctx, w.js, tk, w.keys)
	if err != nil {
		t.Fatal(err)
	}
	dek, wrapped, err := core.ThreadKey(w.ctx, a.Thread)
	if err != nil {
		t.Fatal(err)
	}
	base, err := natsx.WorkspaceBucket(w.ctx, w.js, tk, nil)
	if err != nil {
		t.Fatal(err)
	}
	view, err := base.WithSessionKey(a.Thread, a.ClaimID, dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	const name = "outputs/s1/refused.log"
	info, err := view.Put(w.ctx, tk, a.Thread, name, strings.NewReader("refused output"))
	if err != nil {
		t.Fatal(err)
	}
	stagedID := strings.Split(info.Staged.Staging, "/")[2]
	bad := *info.Staged
	bad.Digest = "SHA-256=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	result := proto.Result{
		V: proto.ProtocolVersion, Kind: proto.ResultCommand, NodeID: "n1", SessionID: w.sid,
		CommandID: a.CommandID, FullOutputKey: name, Staged: &bad,
	}
	stageStream, err := w.js.Stream(w.ctx, "OBJ_stage-"+tk.String())
	if err != nil {
		t.Fatal(err)
	}
	wsRaw, err := w.js.ObjectStore(w.ctx, "ws-"+tk.String())
	if err != nil {
		t.Fatal(err)
	}
	caller := signedAs(&w.ing, callerauth.RoleBridge)

	// While the intent cannot be written, the refusal is never final: the
	// delivery answers 503, the command stays pending and the staged chunks
	// and the reservation survive for the redelivery.
	faults.failIntent.Store(true)
	err = session.CallDeliverResult(w.ctx, caller, "refused-intent", w.sid, "n1", result)
	wantStatus(t, err, http.StatusServiceUnavailable)
	if current := w.state(); current.CommandID != a.CommandID {
		t.Fatalf("the unrecorded refusal changed the pending command: %+v", current)
	}
	if _, err := stageStream.GetLastMsgForSubject(w.ctx, "$O.stage-"+tk.String()+".C."+stagedID); err != nil {
		t.Fatalf("the unrecorded refusal purged the staged chunks: %v", err)
	}
	if _, err := wsRaw.GetInfo(w.ctx, name); !errors.Is(err, jetstream.ErrObjectNotFound) {
		t.Fatalf("the refused output became visible: %v", err)
	}

	// Once the intent can be recorded, the same idempotency key reaches the
	// terminal 422, which is stable, and the refusal's cleanup is complete.
	faults.failIntent.Store(false)
	err = session.CallDeliverResult(w.ctx, caller, "refused-intent", w.sid, "n1", result)
	wantStatus(t, err, http.StatusUnprocessableEntity)
	err = session.CallDeliverResult(w.ctx, caller, "refused-intent", w.sid, "n1", result)
	wantStatus(t, err, http.StatusUnprocessableEntity)
	if _, err := stageStream.GetLastMsgForSubject(w.ctx, "$O.stage-"+tk.String()+".C."+stagedID); !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatalf("the completed refusal left staged chunks: %v", err)
	}
	second, err := view.Put(w.ctx, tk, a.Thread, "outputs/s1/second.log", strings.NewReader("second output"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(w.ctx, tk, a.Thread, a.ClaimID, second.Staged); err != nil {
		t.Fatalf("the refused delivery leaked claim quota: %v", err)
	}
	readDeliveryValue(w.ctx, t, core, tk, a.Thread, "outputs/s1/second.log", "second output")
}

// TestCancelledEnsureOrphansNothing (R3 Task 16c): Restate cancels an Ensure
// while it waits for a claim. A node that claims afterwards gets its new
// sandbox destroyed by Ensure's compensation: the session ends with nothing
// pending and no active sandbox, the node runs no sandbox, and the next
// Ensure works.
func TestCancelledEnsureOrphansNothing(t *testing.T) {
	w := newWorld(t, false)
	done := make(chan error, 1)
	go func() { _, err := w.ensure(); done <- err }()
	a := w.waitPending()
	waitCreatePublished(t, w)
	w.post("/restate/awakeables/"+url.PathEscape(w.awakeableIDFor(a.Waiter, 1))+"/resolve", `""`)
	time.Sleep(time.Second)
	w.startNode()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a cancelled Ensure succeeded")
		}
	case <-time.After(90 * time.Second):
		t.Fatal("the cancelled Ensure did not end")
	}
	if s := w.state(); s.CommandID != "" || s.Waiter != "" || s.Status == session.StatusActive || s.Status == session.StatusPending {
		t.Fatalf("session after a cancelled Ensure: status %q, command pending %v", s.Status, s.CommandID != "")
	}
	if nodeID := stagingClaimForTest(w.ctx, t, w.js, w.sid)["node_id"]; nodeID != "n1" {
		t.Fatalf("compensated claim node = %q, want runtime-bound n1", nodeID)
	}
	waitNodeIdle(t, w)
	if v, err := w.ensure(); err != nil || v.Status != session.StatusActive {
		t.Fatalf("Ensure after the cancelled one = %+v, %v", v, err)
	}
}

// waitCreatePublished waits until the create message is in the work queue,
// so the cancellation lands while Ensure waits for a node.
func waitCreatePublished(t *testing.T, w *deliveryWorld) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if stream, err := w.js.Stream(w.ctx, natsx.StreamSandboxSessions); err == nil {
			if info, err := stream.Info(w.ctx); err == nil && info.State.Msgs > 0 {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the create message was not published")
}

// waitNodeIdle waits until the node took the create message off the work
// queue and then reports, in a heartbeat written after that, no active
// sandbox.
func waitNodeIdle(t *testing.T, w *deliveryWorld) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		stream, err := w.js.Stream(w.ctx, natsx.StreamSandboxSessions)
		if err == nil {
			if info, err := stream.Info(w.ctx); err == nil && info.State.Msgs == 0 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the node never took the create message")
		}
		time.Sleep(100 * time.Millisecond)
	}
	since := time.Now()
	kv, err := w.js.KeyValue(w.ctx, natsx.KVSandboxNodes)
	if err != nil {
		t.Fatalf("node bucket: %v", err)
	}
	for time.Now().Before(deadline) {
		if e, err := kv.Get(w.ctx, "n1"); err == nil && e.Created().After(since) {
			var hb struct {
				Active int `json:"active"`
			}
			if json.Unmarshal(e.Value(), &hb) == nil && hb.Active == 0 {
				return
			}
		}
		time.Sleep(time.Second)
	}
	t.Fatal("the node still runs a sandbox: the cancelled Ensure orphaned it")
}

// malformer resolves a Do's result signal with bytes that are not a result,
// from inside Restate: the case only a bug could produce, since no ingress
// path reaches a named signal.
type malformer struct{}

func (malformer) ServiceName() string { return "Malformer" }

type malformInput struct {
	Invocation string `json:"invocation"`
	Name       string `json:"name"`
	Body       string `json:"body"`
}

func (malformer) Send(ctx restate.Context, in malformInput) error {
	restate.ResolveSignal(ctx, in.Invocation, in.Name, []byte(in.Body), restate.WithBinary)
	return nil
}

// TestMalformedSignalPayloadIsRefused (R3 Task 16c, C1): a result signal
// carrying non-JSON or a JSON string is refused, not a panic that wedges the
// session: Do stops listening for a result, and StopCommand still cancels it.
// Each refusal is counted in agentruntime.sandbox.signal_refused{reason}
// (M-c), the metric the runbook alerts on.
func TestMalformedSignalPayloadIsRefused(t *testing.T) {
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	w := newDeliveryWorld(t)
	for _, body := range []string{`not json`, `"a string"`} {
		w.waitIdle()
		done := w.start("sleep 100; echo late")
		a := w.waitPending()
		if err := w.ing.Call(w.ctx, "Malformer", "", "Send",
			malformInput{Invocation: a.Waiter, Name: "sandbox.result." + a.CommandID, Body: body}, nil); err != nil {
			t.Fatalf("Malformer: %v", err)
		}
		select {
		case d := <-done:
			t.Fatalf("a malformed result (%s) ended the command: %+v, %v", body, d.res, d.err)
		case <-time.After(3 * time.Second):
		}
		if err := session.CallStopCommand(w.ctx, signedAs(&w.ing, callerauth.RoleRuntimeInternal), w.sid); err != nil {
			t.Fatalf("StopCommand: %v", err)
		}
		wantCancelled(t, done, 30*time.Second)
	}
	var refused int64
	for _, p := range collect() {
		if p.Name == "agentruntime.sandbox.signal_refused" && p.Labels["reason"] == "undecodable" {
			refused += p.Value
		}
	}
	if refused != 2 {
		t.Fatalf("signal_refused{reason=undecodable} = %d, want 2", refused)
	}
}
