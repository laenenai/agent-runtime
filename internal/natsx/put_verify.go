package natsx

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/nats-io/nuid"

	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// A "successful" object-store Put can be hollow. The lab measured a 500 MiB
// staged finalize whose ws chunk publishes the server dropped while the
// ingest queue was full (2026-12-25, pn55): the object's meta still recorded
// the intended size and chunk count, the chunks were gone, and the finalize
// reported success — after which the staging purge destroyed the only
// remaining copy. nats.go's ObjectStore.Put cannot be trusted for runtime
// objects: it publishes chunks with best-effort acknowledgement, it purges
// the replaced version's chunks before returning, and its meta publish is
// not compare-and-set, so a concurrent writer's committed version can be
// destroyed by a write that never became visible.
//
// VerifiedPut below is the runtime's own writer for the same object-store
// FORMAT (nats.go's readers, GetInfo and Get, keep working on both old and
// new objects): every chunk publish is acknowledged and checked, the stored
// chunk count is verified before anything is committed, the meta is
// published under a compare-and-set on the name's last meta sequence, and
// the replaced version is retired only after the new meta is committed.

// ErrPutIncomplete refuses an object-store write whose success
// acknowledgement did not leave the object's chunks in the stream. It is
// transient by construction: the caller has changed nothing durable (the
// refused write's own chunks are purged, the staged chunks stay intact), so
// a retry — the bridge's redelivery — is always safe and never cached as a
// verdict about the data. It carries no bucket, object name, NUID or size.
var ErrPutIncomplete = errors.New("natsx: object store put is incomplete")

// ErrPutUnacknowledged refuses an object-store write one of whose publishes
// did not receive its success acknowledgement — including a publish the
// server ingested but never answered. A missing reply is never success: the
// write is transient and the caller retries.
var ErrPutUnacknowledged = errors.New("natsx: object store publish was not acknowledged")

// ErrPutConflict reports that a concurrent writer committed its own version
// of the object first; this write was refused without touching the winner
// or the replaced version. It is transient: the caller retries.
var ErrPutConflict = errors.New("natsx: object store put lost a concurrent write")

const (
	// putVerifyCleanupTimeout bounds the removal of a refused write's own
	// chunk messages. The caller is already returning the failure; this
	// only caps the cleanup, which must survive the caller's context so a
	// cancelled run still leaves no half-written object behind.
	putVerifyCleanupTimeout = 10 * time.Second

	// putVerifyResolveTimeout bounds the stream read that resolves an
	// ambiguous meta commit. Like the cleanup bound it must survive the
	// caller's context: a cancelled context may be the very reason the
	// commit's acknowledgement was missed.
	putVerifyResolveTimeout = 10 * time.Second

	// verifiedChunkWindow bounds how many chunk publishes may be in flight
	// before the writer waits for their acknowledgements. The window keeps
	// a large object's publishes pipelined without letting the reply
	// inbox run unboundedly ahead of the server.
	verifiedChunkWindow = 256
)

// verifiedAckWait bounds how long the checked-ack publisher waits for
// outstanding acknowledgements before a missing reply fails the write. A
// variable so tests shorten it; production always uses the default.
var verifiedAckWait = 10 * time.Second

// putVerifyTestHook runs between a verified write's chunk publications and
// its stored-count verification. Production never sets it; tests use it to
// delete the object's chunk messages so the verification sees exactly the
// hollow object the lab incident produced.
var putVerifyTestHook func(ctx context.Context, js jetstream.JetStream, bucket string, info *jetstream.ObjectInfo)

// verifiedPublishTestHook runs before every publish the checked-ack
// publisher sends, after the reply subject is set (chunks and meta alike).
// Production never sets it; tests use it to strip a reply subject — a
// publish the server ingests but never acknowledges — and to place
// barriers between concurrent writers.
var verifiedPublishTestHook func(m *nats.Msg)

// verifiedResolveRequest sends one request-reply round trip for the resolve's
// deciding read of the current meta (put_verify.go, step 4). Production uses
// the bucket's own connection; tests replace it to fault the read itself —
// an unreadable stream, a lost reply — and to record which JetStream API
// subjects the resolve used.
var verifiedResolveRequest = func(ctx context.Context, nc *nats.Conn, subj string, data []byte) (*nats.Msg, error) {
	return nc.RequestWithContext(ctx, subj, data)
}

// objectChunkSubject is the subject one object version's chunk messages are
// stored under.
func objectChunkSubject(bucket, nuid string) string {
	return "$O." + bucket + ".C." + nuid
}

// objectMetaSubject is the subject one object name's metadata record is
// stored under, with the name encoded exactly as nats.go encodes it.
func objectMetaSubject(bucket, name string) string {
	return "$O." + bucket + ".M." + base64.URLEncoding.EncodeToString([]byte(name))
}

// verifiedPubAckResponse is the server's acknowledgement of one JetStream
// publish: either an ack or an error, never both. The ack is embedded
// inline — the server answers {"stream":…,"seq":…} — exactly as nats.go's
// own pubAckResponse parses it.
type verifiedPubAckResponse struct {
	Type  string              `json:"type"`
	Error *jetstream.APIError `json:"error"`
	*jetstream.PubAck
}

// verifiedAckPublisher publishes object messages with every acknowledgement
// checked. It owns one private reply inbox and one subscription on it for
// its lifetime, so acknowledgements cannot be confused with any other
// publisher's, and a missing reply is detected by the drain deadline rather
// than mistaken for success. It is safe for use from one goroutine, the one
// driving the write.
type verifiedAckPublisher struct {
	nc    *nats.Conn
	inbox string
	sub   *nats.Subscription
	acks  chan *nats.Msg

	mu       sync.Mutex
	inflight int
}

// newVerifiedAckPublisher opens one publisher over the connection that owns
// bucket (natsx.ConnForBucket picks the right account). The inbox respects
// the connection's inbox prefix, so an identity restricted to its own
// _INBOX.<identity>.> tree may subscribe to it.
func newVerifiedAckPublisher(js jetstream.JetStream, bucket string) (*verifiedAckPublisher, error) {
	if !ValidID(bucket) {
		return nil, fmt.Errorf("natsx: object publisher bucket: %w", ErrInvalidID)
	}
	nc := ConnForBucket(js, bucket)
	if nc == nil {
		return nil, errors.New("natsx: object publisher: no NATS connection")
	}
	p := &verifiedAckPublisher{nc: nc, inbox: nc.NewRespInbox(), acks: make(chan *nats.Msg, verifiedChunkWindow)}
	sub, err := nc.ChanSubscribe(p.inbox, p.acks)
	if err != nil {
		return nil, fmt.Errorf("natsx: object publisher reply inbox: %w", err)
	}
	p.sub = sub
	return p, nil
}

// close drops the publisher's reply subscription. A late acknowledgement is
// discarded with it.
func (p *verifiedAckPublisher) close() {
	_ = p.sub.Unsubscribe()
}

// publish sends one message with the publisher's inbox as its reply subject,
// after waiting for the in-flight window to free a slot. The message is
// accounted for the moment it is sent; drain collects its acknowledgement.
func (p *verifiedAckPublisher) publish(ctx context.Context, m *nats.Msg) error {
	if p.outstanding() >= verifiedChunkWindow {
		if _, err := p.drain(ctx); err != nil {
			return err
		}
	}
	m.Reply = p.inbox
	if verifiedPublishTestHook != nil {
		verifiedPublishTestHook(m)
	}
	if err := p.nc.PublishMsg(m); err != nil {
		return fmt.Errorf("natsx: object publish: %w", err)
	}
	p.mu.Lock()
	p.inflight++
	p.mu.Unlock()
	return nil
}

func (p *verifiedAckPublisher) outstanding() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.inflight
}

// consume accounts for one acknowledgement message. An error acknowledgement
// is returned verbatim so the caller can classify it (the meta's
// compare-and-set conflict); a success acknowledgement must name the stream
// and a sequence, or it is not proof the server accepted the publish.
func (p *verifiedAckPublisher) consume(m *nats.Msg) error {
	p.mu.Lock()
	p.inflight--
	p.mu.Unlock()
	var resp verifiedPubAckResponse
	if err := json.Unmarshal(m.Data, &resp); err != nil {
		return ErrPutUnacknowledged
	}
	if resp.Error != nil {
		return resp.Error
	}
	if resp.PubAck == nil || resp.Stream == "" || resp.Sequence == 0 {
		return ErrPutUnacknowledged
	}
	return nil
}

// drain waits until every in-flight publish has been acknowledged. Any error
// acknowledgement is remembered and returned after every other reply has been
// consumed: the caller purges a refused write's chunks when drain returns, so
// returning early can race an accepted chunk into the stream after the purge.
// A reply that never arrives fails once verifiedAckWait (or the context's
// earlier deadline) passes — a missing reply is never success. It returns the
// last acknowledgement consumed, so a single-publish drain (the meta's) can
// read its sequence.
func (p *verifiedAckPublisher) drain(ctx context.Context) (*jetstream.PubAck, error) {
	var last *jetstream.PubAck
	var drainErr error
	fail := func(err error) (*jetstream.PubAck, error) {
		if drainErr != nil {
			return nil, errors.Join(drainErr, err)
		}
		return nil, err
	}
	wait := verifiedAckWait
	if deadline, ok := ctx.Deadline(); ok {
		if remain := time.Until(deadline); remain < wait {
			wait = remain
		}
	}
	for p.outstanding() > 0 {
		timer := time.NewTimer(wait)
		select {
		case m := <-p.acks:
			timer.Stop()
			if err := p.consume(m); err != nil && drainErr == nil {
				drainErr = err
			}
			var resp verifiedPubAckResponse
			if json.Unmarshal(m.Data, &resp) == nil {
				last = resp.PubAck
			}
		case <-timer.C:
			return fail(ErrPutUnacknowledged)
		case <-ctx.Done():
			timer.Stop()
			return fail(fmt.Errorf("natsx: object publish: %w", ctx.Err()))
		}
	}
	return last, drainErr
}

// verifiedCASConflict reports whether err is the server's wrong-last-sequence
// refusal, which is how a compare-and-set publish loses to a concurrent
// writer (both single-replica and clustered forms).
func verifiedCASConflict(err error) bool {
	var apiErr *jetstream.APIError
	return errors.As(err, &apiErr) &&
		(apiErr.ErrorCode == jetstream.JSErrCodeStreamWrongLastSequence ||
			apiErr.ErrorCode == jetstream.JSErrCodeStreamWrongLastSequenceConstant)
}

// verifiedStreamMsgGetPrefix is the leader-handled form of "read the last
// message on one subject": a request to $JS.API.STREAM.MSG.GET.<stream> with
// {"last_by_subj": <subject>}. The direct form
// ($JS.API.DIRECT.GET.<stream>.<subject>), which nats.go's
// GetLastMsgForSubject prefers on every object stream (they are all created
// with AllowDirect), is answered by any replica from its own state: a
// lagging R3 follower that has not seen a just-committed meta answers with
// the replaced version's record or none at all. The resolve decides
// whether to purge a write's own chunks on this read, so only the
// leader-handled form — answered by the stream's leader, linearizable with
// the commit being resolved — may make that decision.
const verifiedStreamMsgGetPrefix = "$JS.API.STREAM.MSG.GET."

// verifiedLastBySubjectRequest is the body of a leader-handled last-message
// read, the same JSON shape nats.go's own stream message get sends.
type verifiedLastBySubjectRequest struct {
	LastFor string `json:"last_by_subj"`
}

// verifiedStreamMsgGetResponse is the server's answer to that read: an
// error or the stored message, never both, in the same JSON shape nats.go's
// own stream message get parses.
type verifiedStreamMsgGetResponse struct {
	Error *jetstream.APIError `json:"error"`
	Msg   *struct {
		Subject  string `json:"subject"`
		Sequence uint64 `json:"seq"`
		Data     []byte `json:"data"`
	} `json:"message"`
}

// verifiedLeaderLastMsg reads the last message stored on one subject of
// stream through the leader-handled form described at
// verifiedStreamMsgGetPrefix, on nc. Its error semantics match nats.go's
// own non-direct GetLastMsgForSubject: the server's message-not-found
// refusal maps to jetstream.ErrMsgNotFound — from the leader, unlike the
// direct form, that refusal proves no message is committed on the subject —
// every other server error is returned as-is, and a reply that carries
// neither an error nor a message is refused rather than guessed at. The
// round trip is bounded by ctx's deadline, which the resolve always sets.
func verifiedLeaderLastMsg(ctx context.Context, nc *nats.Conn, stream, subject string) (*jetstream.RawStreamMsg, error) {
	if !ValidID(strings.TrimPrefix(stream, "OBJ_")) {
		return nil, fmt.Errorf("natsx: resolve stream: %w", ErrInvalidID)
	}
	req, err := json.Marshal(verifiedLastBySubjectRequest{LastFor: subject})
	if err != nil {
		return nil, fmt.Errorf("natsx: encode resolve read: %w", err)
	}
	resp, rerr := verifiedResolveRequest(ctx, nc, verifiedStreamMsgGetPrefix+stream, req)
	if rerr != nil {
		return nil, rerr
	}
	var body verifiedStreamMsgGetResponse
	if uerr := json.Unmarshal(resp.Data, &body); uerr != nil {
		return nil, fmt.Errorf("natsx: resolve read: %w", uerr)
	}
	if body.Error != nil {
		if body.Error.ErrorCode == jetstream.JSErrCodeMessageNotFound {
			return nil, jetstream.ErrMsgNotFound
		}
		return nil, body.Error
	}
	if body.Msg == nil {
		return nil, fmt.Errorf("natsx: resolve read: %w", jetstream.ErrInvalidJetStreamResponse)
	}
	return &jetstream.RawStreamMsg{
		Subject:  body.Msg.Subject,
		Sequence: body.Msg.Sequence,
		Data:     body.Msg.Data,
	}, nil
}

// VerifiedPutOpt configures one VerifiedPut.
type VerifiedPutOpt func(*verifiedPutOpts)

type verifiedPutOpts struct {
	retire func(ctx context.Context, previousNUID string) error
}

// WithVerifiedRetire replaces the post-commit retire — purging the replaced
// version's chunk messages — with the caller's own retire step. The staged
// finalize uses it: the replaced claim's durable release intent must be
// recorded before its chunks are destroyed, which is exactly the ordering
// its retire step performs.
func WithVerifiedRetire(retire func(ctx context.Context, previousNUID string) error) VerifiedPutOpt {
	return func(o *verifiedPutOpts) { o.retire = retire }
}

// VerifiedPut writes r as one object into bucket under meta.Name, in the
// nats.go object-store format so nats.go's Get and GetInfo (and every reader
// built on them) read what it writes and vice versa. It is the only writer
// the runtime uses for object-store objects:
//
//  1. the bucket and name are validated, and the current meta's stream
//     sequence is read as the write's compare-and-set baseline (0 if the
//     name is absent);
//  2. the chunks are published to $O.<bucket>.C.<newnuid> with every
//     acknowledgement checked — any error, any server refusal (a 429
//     included) and any missing reply fail the write before anything is
//     committed;
//  3. the stored chunk count for the new NUID is verified against what the
//     writer published, through one subject-filtered stream info;
//  4. the meta is published — rollup, the same JSON shape as nats.go —
//     under Nats-Expected-Last-Subject-Sequence set to the baseline. An
//     error or a missing reply on this publish is ambiguous — the server
//     may have committed the meta and lost only the acknowledgement — so
//     it is resolved against the stream before anything is purged, through
//     the leader-handled $JS.API.STREAM.MSG.GET.<stream> read (never the
//     replica-answered direct form, which a lagging follower of a
//     replicated stream answers with the replaced version's meta or none
//     at all): a meta that names this write's NUID committed, and the
//     write continues to step 5; a leader's meta that names another
//     writer's, or none at all, proves this write's own meta did not
//     commit (or lost a later race, in which case the winner has already
//     retired the replaced version), so only this write's own chunks are
//     purged and the original refusal is returned — ErrPutConflict when
//     the server named the race. A stream that cannot answer — any error,
//     timeout or "no responders" on the leader read — purges nothing and
//     returns a transient error;
//  5. only after the new meta is committed is the replaced version retired
//     (its chunk messages purged). A retire failure leaves garbage for the
//     sweep, never data loss;
//  6. on any failure before the meta publish the write purges only its own
//     new chunks. It never touches the meta (it never published one) and
//     never another NUID's chunks.
//
// It returns the committed object's information — with a client-side
// ModTime, exactly as nats.go's Put does — and the committed meta's stream
// sequence, which a caller that updates the object's metadata afterwards
// must use as the compare-and-set baseline of that update.
func VerifiedPut(ctx context.Context, js jetstream.JetStream, bucket string, meta jetstream.ObjectMeta, r io.Reader, opts ...VerifiedPutOpt) (*jetstream.ObjectInfo, uint64, error) {
	var o verifiedPutOpts
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if !ValidID(bucket) || !validObjectName(meta.Name) {
		return nil, 0, fmt.Errorf("natsx: object put: %w", ErrInvalidID)
	}
	if meta.Opts != nil && meta.Opts.Link != nil {
		return nil, 0, fmt.Errorf("natsx: object put: %w", jetstream.ErrLinkNotAllowed)
	}
	if meta.Opts == nil {
		meta.Opts = &jetstream.ObjectMetaOptions{ChunkSize: workspaceChunkSize}
	} else if meta.Opts.ChunkSize == 0 {
		meta.Opts.ChunkSize = workspaceChunkSize
	}
	stream, err := js.Stream(ctx, "OBJ_"+bucket)
	if err != nil {
		return nil, 0, fmt.Errorf("natsx: open object stream for put: %w", err)
	}
	// The resolve's leader-handled read travels on the bucket's own
	// connection, so an account-routed facade (RouteAccounts) reads the
	// account that owns the bucket.
	resolveConn := ConnForBucket(js, bucket)
	if resolveConn == nil {
		return nil, 0, errors.New("natsx: object put resolve: no NATS connection")
	}

	// Step 1: the compare-and-set baseline. The last message on the meta
	// subject is the name's current version — a live object or a
	// tombstone, whose leftover chunks a later overwrite retires too. This
	// one read may stay on the direct form: a stale baseline cannot purge
	// anything, it can only make the compare-and-set publish below lose to
	// the stream's actual state — a clean, retried refusal.
	prevSeq := uint64(0)
	prevNUID := ""
	metaSubj := objectMetaSubject(bucket, meta.Name)
	if msg, merr := stream.GetLastMsgForSubject(ctx, metaSubj); merr == nil {
		var prev jetstream.ObjectInfo
		if uerr := json.Unmarshal(msg.Data, &prev); uerr != nil {
			return nil, 0, fmt.Errorf("natsx: read current object meta: %w", uerr)
		}
		prevSeq, prevNUID = msg.Sequence, prev.NUID
	} else if !errors.Is(merr, jetstream.ErrMsgNotFound) {
		return nil, 0, fmt.Errorf("natsx: read current object meta: %w", merr)
	}

	// Steps 2 and 3: publish the chunks with checked acknowledgements,
	// then verify the stream holds exactly what the meta will claim.
	pub, err := newVerifiedAckPublisher(js, bucket)
	if err != nil {
		return nil, 0, err
	}
	defer pub.close()
	newnuid := nuid.Next()
	if !ValidID(newnuid) {
		return nil, 0, fmt.Errorf("natsx: object put nuid: %w", ErrInvalidID)
	}
	chunkSubj := objectChunkSubject(bucket, newnuid)
	purgeOwn := func() error {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), putVerifyCleanupTimeout)
		defer cancel()
		return stream.Purge(cctx, jetstream.WithPurgeSubject(chunkSubj))
	}
	fail := func(perr error) (*jetstream.ObjectInfo, uint64, error) {
		// Step 6, for failures before the meta publish: purge only this
		// write's own chunks, never the meta (none was published) and never
		// another NUID's.
		if cerr := purgeOwn(); cerr != nil {
			perr = errors.Join(perr, fmt.Errorf("natsx: purge refused object chunks: %w", cerr))
		}
		return nil, 0, perr
	}

	h := sha256.New()
	buf := make([]byte, meta.Opts.ChunkSize)
	var total uint64
	var chunks uint32
	for {
		if cerr := ctx.Err(); cerr != nil {
			return fail(fmt.Errorf("natsx: object put: %w", cerr))
		}
		n, rerr := r.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
			total += uint64(n)
			chunks++
			if perr := pub.publish(ctx, &nats.Msg{Subject: chunkSubj, Data: buf[:n]}); perr != nil {
				return fail(perr)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return fail(fmt.Errorf("natsx: read object data: %w", rerr))
		}
	}
	if _, derr := pub.drain(ctx); derr != nil {
		return fail(derr)
	}

	info := &jetstream.ObjectInfo{
		Bucket: bucket, NUID: newnuid, ObjectMeta: meta,
		Size: total, Chunks: chunks, Digest: objectDigest(h),
	}
	if verr := verifyStoredObject(ctx, js, bucket, info); verr != nil {
		return fail(verr)
	}

	// retireCommitted runs step 5 for a meta the stream proved committed
	// at seq: the replaced version is retired only after the commit, and a
	// retire failure leaves garbage for the sweep, never data loss — the
	// new object is whole and readable either way.
	retireCommitted := func(seq uint64) (*jetstream.ObjectInfo, uint64, error) {
		if prevNUID != "" && ValidID(prevNUID) && prevNUID != newnuid {
			retire := o.retire
			if retire == nil {
				retire = func(ctx context.Context, previousNUID string) error {
					return stream.Purge(ctx, jetstream.WithPurgeSubject(objectChunkSubject(bucket, previousNUID)))
				}
			}
			if rerr := retire(ctx, prevNUID); rerr != nil {
				slog.Warn("natsx: retired object chunk cleanup failed; sweep will retry", "reason", "nats")
			}
		}
		info.ModTime = time.Now().UTC() // This time is not actually the server's
		return info, seq, nil
	}

	// resolveMetaCommit decides the meta publish's ambiguous failure — an
	// error or a missing reply, either of which can hide a commit the
	// server already made — from the stream itself, never from the
	// failure: purging on the failure alone is how a committed object's
	// only chunks were destroyed. The deciding read is the leader-handled
	// verifiedLeaderLastMsg, never the direct form a lagging replica of a
	// replicated stream can answer with the replaced version's meta or
	// none at all — an answer indistinguishable from "the commit never
	// happened", and the one whose purge would destroy the committed
	// object's only chunks.
	resolveMetaCommit := func(perr error) (*jetstream.ObjectInfo, uint64, error) {
		// The caller's context may be the very reason the acknowledgement
		// was missed, so the deciding read carries its own bound.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), putVerifyResolveTimeout)
		defer cancel()
		msg, rerr := verifiedLeaderLastMsg(rctx, resolveConn, "OBJ_"+bucket, metaSubj)
		if rerr != nil && !errors.Is(rerr, jetstream.ErrMsgNotFound) {
			// The commit's outcome is unknown, so nothing is purged: a
			// purge here could destroy a committed object's only chunks.
			// The unretired chunks stay as garbage instead, bounded
			// without the writer's help — the workspace and skill streams
			// expire every message through their MaxAge TTL
			// (WORKSPACE_TTL and SkillStoreRetention), and a staging
			// bucket's orphan chunks, which no TTL covers, are purged by
			// the sandbox backstop sweep. The error stays transient, so
			// the redelivery retries.
			return nil, 0, errors.Join(perr, fmt.Errorf("natsx: resolve object meta commit: %w", rerr))
		}
		if rerr == nil {
			var current jetstream.ObjectInfo
			if uerr := json.Unmarshal(msg.Data, &current); uerr != nil {
				return nil, 0, errors.Join(perr, fmt.Errorf("natsx: resolve object meta commit: %w", uerr))
			}
			if current.NUID == newnuid {
				// The meta names this write's NUID: the commit happened,
				// only its acknowledgement was lost. Complete the write.
				return retireCommitted(msg.Sequence)
			}
		}
		// No meta at all, or another writer's — proven by the stream's
		// leader, so the answer cannot be a replica's lag: this write's
		// meta did not commit, or it committed and lost a later race, in
		// which case the winner's own retire has already replaced the
		// previous version. Either way only this write's own chunks are
		// garbage: purge them and surface the original refusal, the
		// conflict when the server named one.
		if cerr := purgeOwn(); cerr != nil {
			perr = errors.Join(perr, fmt.Errorf("natsx: purge refused object chunks: %w", cerr))
		}
		if verifiedCASConflict(perr) {
			return nil, 0, ErrPutConflict
		}
		return nil, 0, perr
	}

	// Step 4: commit the meta under the compare-and-set. Losing the race is
	// a clean refusal — but only once the stream proves this write's meta
	// did not commit: an error or a missing reply on this publish is
	// ambiguous, and purging then would destroy the committed object's only
	// chunks.
	data, merr := json.Marshal(info)
	if merr != nil {
		return fail(fmt.Errorf("natsx: encode object meta: %w", merr))
	}
	mm := nats.NewMsg(metaSubj)
	mm.Header.Set(jetstream.MsgRollup, jetstream.MsgRollupSubject)
	mm.Header.Set(jetstream.ExpectedLastSubjSeqHeader, strconv.FormatUint(prevSeq, 10))
	mm.Data = data
	if perr := pub.publish(ctx, mm); perr != nil {
		return resolveMetaCommit(perr)
	}
	ack, derr := pub.drain(ctx)
	if derr != nil {
		return resolveMetaCommit(derr)
	}
	if ack == nil {
		return resolveMetaCommit(ErrPutUnacknowledged)
	}
	return retireCommitted(ack.Sequence)
}

// verifiedUpdateMeta re-publishes one committed object's metadata — the same
// JSON shape nats.go's UpdateMeta writes — under a compare-and-set on the
// meta subject's last sequence, so a concurrent writer that replaced the
// object between the write and this update is never clobbered: the update
// loses with ErrPutConflict instead. expect is the sequence the committing
// VerifiedPut returned. It returns the new meta sequence for a further
// chained update.
func verifiedUpdateMeta(ctx context.Context, js jetstream.JetStream, bucket, name string, info *jetstream.ObjectInfo, expect uint64) (uint64, error) {
	if !ValidID(bucket) || !validObjectName(name) || info == nil || !ValidID(info.NUID) {
		return 0, fmt.Errorf("natsx: update object meta: %w", ErrInvalidID)
	}
	// The stored record carries a zero mtime, exactly as nats.go's own meta
	// publishes do; readers take the time from the message, not the record.
	stored := *info
	stored.ModTime = time.Time{}
	data, err := json.Marshal(&stored)
	if err != nil {
		return 0, fmt.Errorf("natsx: encode object meta: %w", err)
	}
	pub, err := newVerifiedAckPublisher(js, bucket)
	if err != nil {
		return 0, err
	}
	defer pub.close()
	mm := nats.NewMsg(objectMetaSubject(bucket, name))
	mm.Header.Set(jetstream.MsgRollup, jetstream.MsgRollupSubject)
	mm.Header.Set(jetstream.ExpectedLastSubjSeqHeader, strconv.FormatUint(expect, 10))
	mm.Data = data
	if err := pub.publish(ctx, mm); err != nil {
		return 0, err
	}
	ack, derr := pub.drain(ctx)
	if derr != nil {
		if verifiedCASConflict(derr) {
			return 0, ErrPutConflict
		}
		return 0, derr
	}
	if ack == nil {
		return 0, ErrPutUnacknowledged
	}
	return ack.Sequence, nil
}

// verifyStoredObject is the fail-safe check behind the count verification of
// every verified write, and the distrust of existing metas: it compares the
// chunk count a meta claims with the number of messages the stream actually
// holds under the object's chunk subject, read through one subject-filtered
// stream info: no read-back of the data itself. The per-subject answer the
// server returns is the message count (StreamState.Subjects); per-subject
// byte totals are not part of it, so the count is the fail-safe comparison.
//
// A mismatch is recorded (metric and WARN, reason only) and refused with
// ErrPutIncomplete. A stream info that cannot be read is returned as an
// ordinary error: the object is not known broken, so nothing is assumed and
// the caller retries.
func verifyStoredObject(ctx context.Context, js jetstream.JetStream, bucket string, info *jetstream.ObjectInfo) error {
	if info == nil || !ValidID(info.NUID) || !ValidID(bucket) {
		return fmt.Errorf("natsx: verify stored object: %w", ErrInvalidID)
	}
	if putVerifyTestHook != nil {
		putVerifyTestHook(ctx, js, bucket, info)
	}
	stream, err := js.Stream(ctx, "OBJ_"+bucket)
	if err != nil {
		return fmt.Errorf("natsx: open object stream for verify: %w", err)
	}
	subject := objectChunkSubject(bucket, info.NUID)
	sinfo, err := stream.Info(ctx, jetstream.WithSubjectFilter(subject))
	if err != nil {
		return fmt.Errorf("natsx: read stored object chunks: %w", err)
	}
	if held := sinfo.State.Subjects[subject]; held != uint64(info.Chunks) {
		telemetry.NewPutVerifyFailedCounter(nil).Add(ctx, telemetry.PutVerifyChunkCount)
		slog.Warn("natsx: object store put verification failed", "reason", string(telemetry.PutVerifyChunkCount))
		return ErrPutIncomplete
	}
	return nil
}
