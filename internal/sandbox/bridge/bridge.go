// Package bridge is the trusted link between untrusted sandbox nodes and the
// durable SandboxSession objects.
//
// A node publishes a result to "sandbox.results.<node>.<sid>", but it may not
// touch Restate, and it may not address another session's subject. The bridge
// is the only process that both speaks NATS and speaks Restate: it checks the
// result against the session's current assignment before resolving the
// awakeable the session is waiting on. A result that fails any check is a
// security event: it is logged, acked and never delivered.
//
// It also relays a session's stdout/stderr frames to run events. Nodes may not
// publish run events directly, so the bridge converts each frame into a CUSTOM
// event only when the session's assignment says that node is active.
//
// Invariant: no result reaches a handler without Verify accepting it, and no
// frame becomes an event unless the assignment names that node and is active.
package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/natsx"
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
	nakDelay     = time.Second
)

// Ingress is the slice of the Restate ingress client this package needs. It is
// declared here so the bridge can be tested without a Restate server.
type Ingress interface {
	GetAssignment(ctx context.Context, sid string) (session.Assignment, error)
	ResolveAwakeable(ctx context.Context, id string, payload any) error
	MarkExpired(ctx context.Context, sid string) error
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
	a   session.Assignment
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

// handle verifies one result and completes the awakeable it belongs to. A
// result that fails verification is a security event and is acked, so a
// hostile node cannot make the server redeliver it. An ingress failure is
// transient and is retried.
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

	mctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	a, err := b.ing.GetAssignment(mctx, sid)
	if err != nil {
		b.log.Warn("bridge: get assignment", "node", nodeID, "session", sid, "error", err)
		_ = msg.NakWithDelay(nakDelay)
		return
	}
	if err := Verify(nodeID, sid, a, r); err != nil {
		b.log.Warn("bridge: security: rejected sandbox result", "node", nodeID, "session", sid, "reason", err)
		_ = msg.Ack()
		return
	}
	if r.Kind == proto.ResultExpired {
		// A backstop expiry is not an answer to an awakeable: the node
		// archived and destroyed the sandbox, and the session must move to
		// expired so the next Ensure restores the files.
		if err := b.ing.MarkExpired(mctx, sid); err != nil {
			b.log.Warn("bridge: mark expired", "node", nodeID, "session", sid, "error", err)
			_ = msg.NakWithDelay(nakDelay)
			return
		}
		_ = msg.Ack()
		return
	}
	if err := b.ing.ResolveAwakeable(mctx, r.AwakeableID, r); err != nil {
		b.log.Warn("bridge: resolve awakeable", "node", nodeID, "session", sid, "error", err)
		_ = msg.NakWithDelay(nakDelay)
		return
	}
	_ = msg.Ack()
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
func (b *Bridge) assignment(ctx context.Context, sid string) (session.Assignment, error) {
	b.mu.Lock()
	cached, ok := b.cache[sid]
	b.mu.Unlock()
	if ok && time.Now().Before(cached.exp) {
		return cached.a, nil
	}

	a, err := b.ing.GetAssignment(ctx, sid)
	if err != nil {
		return session.Assignment{}, err
	}
	b.mu.Lock()
	b.cache[sid] = cachedAssignment{a: a, exp: time.Now().Add(assignmentTTL)}
	b.mu.Unlock()
	return a, nil
}

// Verify is the trust boundary for one node result. Every rule is necessary:
// the subject names the node and session, the assignment names the awakeable
// the handler is waiting on, and only a node that is pending may claim a
// session or an active node may answer its commands.
func Verify(subjNode, subjSID string, a session.Assignment, r proto.Result) error {
	switch {
	case !natsx.ValidID(subjNode):
		return fmt.Errorf("verify: node id: %w", natsx.ErrInvalidID)
	case !natsx.ValidID(subjSID):
		return fmt.Errorf("verify: session id: %w", natsx.ErrInvalidID)
	case r.SessionID != subjSID:
		return errors.New("verify: result session does not match its subject")
	}

	// A backstop expiry answers no awakeable: it is a lifecycle notice from
	// the node that held the sandbox. Only that node, and only while the
	// sandbox is active, may send one.
	if r.Kind == proto.ResultExpired {
		switch {
		case a.Status != session.StatusActive:
			return errors.New("verify: session is not active")
		case a.NodeID != subjNode:
			return errors.New("verify: node is not the session's assigned node")
		}
		return nil
	}

	switch {
	case a.PendingAwakeable == "":
		return errors.New("verify: session is not waiting on a result")
	case r.AwakeableID != a.PendingAwakeable:
		return errors.New("verify: result does not answer the pending awakeable")
	}

	switch r.Kind {
	case proto.ResultAssigned:
		switch {
		case a.Status != session.StatusPending:
			return errors.New("verify: session is not waiting for an assignment")
		case r.NodeID != subjNode:
			return errors.New("verify: assignment names a different node")
		}
	case proto.ResultCommand:
		switch {
		case a.Status != session.StatusActive:
			return errors.New("verify: session is not active")
		case a.NodeID != subjNode:
			return errors.New("verify: node is not the session's assigned node")
		}
	default:
		return errors.New("verify: unknown result kind")
	}
	return nil
}

// RelayFrame converts one node output frame into a CUSTOM run event. The node
// in the argument is the node the frame's subject named, so a frame published
// on another node's subject is refused here even if it reached the bridge.
func RelayFrame(subjNode, sid string, a session.Assignment, frame []byte, pub events.Publisher) error {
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
		Tenant:  a.TenantKey.String(),
		RunID:   sid,
		Type:    events.Custom,
		Payload: payload,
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
