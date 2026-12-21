// Package bridge is the trusted link between untrusted sandbox nodes and the
// durable SandboxSession objects.
//
// A node publishes a result to "sandbox.results.<node>.<sid>", but it may not
// touch Restate, and it may not address another session's subject. The bridge
// is the only process that both speaks NATS and speaks Restate: it delivers
// each result, with the node its subject named, through the signed
// SandboxGate/DeliverResult (caller role bridge). The session verifies it
// against its assignment inside Restate (session.VerifyResult) and only then
// hands it to the waiting handler; the bridge never sees an awakeable id. A
// result the session refuses is a security event: it is logged, acked and
// never delivered.
//
// It also relays a session's stdout/stderr frames to run events. Nodes may not
// publish run events directly, so the bridge converts each frame into a CUSTOM
// event only when the session's assignment says that node is active.
//
// Invariant: no result reaches a handler without session.VerifyResult
// accepting it inside Restate, and no frame becomes an event unless the
// assignment names that node and is active.
package bridge

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
)

const (
	// consumerName is the durable consumer on SANDBOX_RESULTS. Every bridge
	// replica shares it, so a result is handled once even across restarts.
	consumerName = "bridge"

	// relaySubject matches exactly "sandbox.node.<node>.<sid>.out".
	relaySubject = "sandbox.node.*.*.out"

	// assignmentTTL is how long a relayed frame may reuse an assignment. Frame
	// volume is high and assignments change only on Ensure or Destroy.
	assignmentTTL = 10 * time.Second

	relayTimeout = 5 * time.Second

	// maxDeliver bounds how often one result is offered to the bridge. With
	// the backoff below (1 s doubling to 1 min) it is about 45 minutes of
	// retries; a result still undeliverable then is dead-lettered: logged at
	// error and terminated.
	maxDeliver  = 50
	nakDelayMin = time.Second
	nakDelayMax = time.Minute
)

// nakDelay is the delay before the n-th redelivery of a result (n from 1).
func nakDelay(delivered uint64) time.Duration {
	d := nakDelayMin
	for i := uint64(1); i < delivered && d < nakDelayMax; i++ {
		d *= 2
	}
	if d > nakDelayMax {
		return nakDelayMax
	}
	return d
}

// Ingress is the slice of the Restate ingress client this package needs. It is
// declared here so the bridge can be tested without a Restate server.
type Ingress interface {
	// GetAssignment reads the relay view through SandboxGate/GetAssignment.
	GetAssignment(ctx context.Context, sid string) (session.RelayView, error)
	// DeliverResult delivers one result through SandboxGate/DeliverResult.
	// seq is the result's stream sequence and raw its exact bytes: together
	// they name one Restate invocation per message (IdempotencyKey).
	DeliverResult(ctx context.Context, seq uint64, raw []byte, sid, nodeID string, r proto.Result) error
}

// RestateIngress is the production Ingress: the Restate ingress client,
// whose Caller must hold the bridge's caller key.
type RestateIngress struct {
	Ingress *restatex.Ingress
}

// GetAssignment reads the session's relay view through the signed gate. sid
// is the result or frame subject's, already validated.
func (r RestateIngress) GetAssignment(ctx context.Context, sid string) (session.RelayView, error) {
	return session.CallGetAssignment(ctx, r.Ingress, sid)
}

// DeliverResult delivers one result through the signed gate, with the
// idempotency key IdempotencyKey(kid, seq, raw).
func (r RestateIngress) DeliverResult(ctx context.Context, seq uint64, raw []byte, sid, nodeID string, res proto.Result) error {
	kid := "unsigned"
	if r.Ingress.Caller != nil {
		kid = r.Ingress.Caller.KeyID()
	}
	key := ""
	if seq > 0 {
		key = IdempotencyKey(kid, seq, raw)
	}
	return session.CallDeliverResult(ctx, r.Ingress, key, sid, nodeID, res)
}

// IdempotencyKey is the Restate idempotency key of one result delivery:
// "result:" + hex(SHA-256(kid, stream sequence, raw result bytes)), each field
// length-prefixed. Restate caches an invocation's answer under its key for a
// day, refusals included, so a key an outsider can compute is a key an
// outsider can squat with an unsigned call, and the genuine result would get
// the cached 403. The raw result carries the command's random 128-bit id,
// which no outsider knows. The kid is in it so that after a key fix a refusal
// cached under the old key is not replayed.
func IdempotencyKey(kid string, seq uint64, raw []byte) string {
	h := sha256.New()
	field := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], seq)
	field([]byte(kid))
	field(s[:])
	field(raw)
	return "result:" + hex.EncodeToString(h.Sum(nil))
}

// Bridge consumes verified node results and relays session output frames.
type Bridge struct {
	js  jetstream.JetStream
	nc  *nats.Conn
	ing Ingress
	pub events.Publisher
	log *slog.Logger

	// ctx is the Run lifetime, used by the core-NATS subscription callbacks,
	// which receive no context of their own.
	ctx context.Context

	mu    sync.Mutex
	cache map[string]cachedAssignment
}

type cachedAssignment struct {
	a   session.RelayView
	exp time.Time
}

// New returns a bridge. Its Run consumes results until ctx ends.
func New(js jetstream.JetStream, nc *nats.Conn, ing Ingress, pub events.Publisher) *Bridge {
	return &Bridge{
		js:    js,
		nc:    nc,
		ing:   ing,
		pub:   pub,
		log:   slog.Default(),
		cache: make(map[string]cachedAssignment),
	}
}

// Run consumes SANDBOX_RESULTS and relays output frames until ctx is cancelled.
func (b *Bridge) Run(ctx context.Context) error {
	if b.nc == nil || b.js == nil || b.ing == nil || b.pub == nil {
		return errors.New("bridge: missing NATS, JetStream, ingress or publisher")
	}
	b.ctx = ctx

	sub, err := b.nc.Subscribe(relaySubject, b.relay)
	if err != nil {
		return fmt.Errorf("bridge: subscribe output frames: %w", err)
	}
	defer func() { _ = sub.Unsubscribe() }()

	cons, err := b.js.CreateOrUpdateConsumer(ctx, natsx.StreamSandboxResults, jetstream.ConsumerConfig{
		Durable:       consumerName,
		AckPolicy:     jetstream.AckExplicitPolicy,
		DeliverPolicy: jetstream.DeliverAllPolicy,
		AckWait:       60 * time.Second,
		MaxDeliver:    maxDeliver,
	})
	if err != nil {
		return fmt.Errorf("bridge: consumer %s: %w", consumerName, err)
	}

	for {
		if ctx.Err() != nil {
			return nil
		}
		batch, err := cons.Fetch(1, jetstream.FetchMaxWait(time.Second))
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			b.log.Warn("bridge: fetch", "error", err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(250 * time.Millisecond):
			}
			continue
		}
		for msg := range batch.Messages() {
			b.handle(ctx, msg)
		}
		if err := batch.Error(); err != nil && !errors.Is(err, nats.ErrTimeout) && ctx.Err() == nil {
			b.log.Warn("bridge: fetch", "error", err)
		}
	}
}

// handle delivers one result through the signed gate. A stale result (409)
// is acked at info; a result the session refuses (422) is a security event and
// is acked, so a hostile node cannot make the server redeliver it. Any other
// failure is retried with backoff until the last delivery attempt, then
// dead-lettered.
func (b *Bridge) handle(ctx context.Context, msg jetstream.Msg) {
	nodeID, sid, ok := proto.ParseResultSubject(msg.Subject())
	if !ok {
		b.log.Warn("bridge: security: malformed result subject", "subject", msg.Subject())
		_ = msg.Term()
		return
	}
	var r proto.Result
	if err := json.Unmarshal(msg.Data(), &r); err != nil {
		b.log.Warn("bridge: security: malformed result", "node", nodeID, "session", sid)
		_ = msg.Term()
		return
	}
	if r.V != proto.ProtocolVersion {
		b.log.Warn("bridge: refused a result of an unsupported protocol version", "node", nodeID, "session", sid)
		_ = msg.Term()
		return
	}
	var seq, delivered uint64
	if md, err := msg.Metadata(); err == nil {
		seq, delivered = md.Sequence.Stream, md.NumDelivered
	}

	mctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	err := b.ing.DeliverResult(mctx, seq, msg.Data(), sid, nodeID, r)
	switch {
	case err == nil:
		_ = msg.Ack()
	case httpStatus(err) == http.StatusConflict:
		// The result answers no current command: late after a timeout, or a
		// redelivery after a success.
		b.log.Info("bridge: stale sandbox result", "node", nodeID, "session", sid, "reason", "stale")
		_ = msg.Ack()
	case httpStatus(err) == http.StatusUnprocessableEntity:
		// The session verified the result against its assignment and
		// refused it (wrong node, session, status or kind).
		b.log.Warn("bridge: security: rejected sandbox result", "node", nodeID, "session", sid)
		_ = msg.Ack()
	case delivered >= maxDeliver:
		b.log.Error("bridge: dead letter: sandbox result dropped after the last delivery attempt",
			"node", nodeID, "session", sid, "reason", deliverFailureReason(err), "deliveries", delivered)
		_ = msg.Term()
	default:
		// Retried, a refused caller (403: a misconfigured key or clock)
		// included: the result stays in the stream until it can be delivered
		// or is dead-lettered.
		b.log.Warn("bridge: deliver result", "node", nodeID, "session", sid, "reason", deliverFailureReason(err))
		_ = msg.NakWithDelay(nakDelay(delivered))
	}
}

// httpStatus is the ingress status of err, 0 for any other failure.
func httpStatus(err error) int {
	var httpErr *restatex.HTTPError
	if errors.As(err, &httpErr) {
		return httpErr.Status
	}
	return 0
}

// deliverFailureReason is the bounded reason a failed delivery's log carries;
// the error itself may echo the request.
func deliverFailureReason(err error) string {
	status := httpStatus(err)
	switch {
	case status == http.StatusForbidden:
		return "caller_refused"
	case status >= 500:
		return "http_5xx"
	case status != 0:
		return "http_4xx"
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
		return "timeout"
	default:
		return "transport"
	}
}

// relay turns one output frame into a run event, using a briefly cached
// assignment. A frame from a session the cache does not know is dropped: it
// costs UI smoothness, never correctness.
func (b *Bridge) relay(m *nats.Msg) {
	nodeID, sid, ok := parseFrameSubject(m.Subject)
	if !ok {
		b.log.Warn("bridge: security: malformed output subject", "subject", m.Subject)
		return
	}
	ctx, cancel := context.WithTimeout(b.ctx, relayTimeout)
	defer cancel()

	a, err := b.assignment(ctx, sid)
	if err != nil {
		b.log.Warn("bridge: relay: get assignment", "node", nodeID, "session", sid, "error", err)
		return
	}
	if err := RelayFrame(nodeID, sid, a, m.Data, b.pub); err != nil {
		b.log.Debug("bridge: relay dropped frame", "node", nodeID, "session", sid, "error", err)
	}
}

// assignment returns the cached assignment when it is fresh, otherwise fetches
// it. Cache misses cannot distinguish a new session from a slow one, so a
// failed fetch simply drops the frame.
func (b *Bridge) assignment(ctx context.Context, sid string) (session.RelayView, error) {
	b.mu.Lock()
	cached, ok := b.cache[sid]
	b.mu.Unlock()
	if ok && time.Now().Before(cached.exp) {
		return cached.a, nil
	}

	a, err := b.ing.GetAssignment(ctx, sid)
	if err != nil {
		return session.RelayView{}, err
	}
	b.mu.Lock()
	b.cache[sid] = cachedAssignment{a: a, exp: time.Now().Add(assignmentTTL)}
	b.mu.Unlock()
	return a, nil
}

// RelayFrame converts one node output frame into a CUSTOM run event. The node
// in the argument is the node the frame's subject named, so a frame published
// on another node's subject is refused here even if it reached the bridge.
func RelayFrame(subjNode, sid string, a session.RelayView, frame []byte, pub events.Publisher) error {
	switch {
	case !natsx.ValidID(subjNode) || !natsx.ValidID(sid):
		return natsx.ErrInvalidID
	case a.Status != session.StatusActive:
		return errors.New("relay: session is not active")
	case a.NodeID != subjNode:
		return errors.New("relay: node is not the session's assigned node")
	case pub == nil:
		return errors.New("relay: no publisher")
	}

	var f struct {
		JobID  string `json:"job_id"`
		Stream string `json:"stream"`
		Data   string `json:"data"`
	}
	if err := json.Unmarshal(frame, &f); err != nil {
		// The frame's content is user code's output; it must not reach a log
		// line through an error string.
		return errors.New("relay: malformed frame")
	}

	payload, err := json.Marshal(struct {
		Name   string `json:"name"`
		JobID  string `json:"job_id"`
		Stream string `json:"stream"`
		Data   string `json:"data"`
	}{Name: "sandbox.output", JobID: f.JobID, Stream: f.Stream, Data: f.Data})
	if err != nil {
		return fmt.Errorf("relay: encode event: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), relayTimeout)
	defer cancel()
	if err := pub.Publish(ctx, events.Event{
		TenantKey: a.TenantKey,
		RunID:     sid,
		Type:      events.Custom,
		Payload:   payload,
	}); err != nil {
		return fmt.Errorf("relay: publish event: %w", err)
	}
	return nil
}

// parseFrameSubject splits "sandbox.node.<node>.<sid>.out", rejecting any
// other shape or an invalid ID.
func parseFrameSubject(subj string) (nodeID, sid string, ok bool) {
	parts := strings.Split(subj, ".")
	if len(parts) != 5 || parts[0] != "sandbox" || parts[1] != "node" || parts[4] != "out" {
		return "", "", false
	}
	if !natsx.ValidID(parts[2]) || !natsx.ValidID(parts[3]) {
		return "", "", false
	}
	return parts[2], parts[3], true
}
