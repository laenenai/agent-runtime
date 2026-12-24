package natsx

import (
	"context"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// ConnectKeys opens the connection used by a process's KEYS-account buckets.
// It deliberately has separate options from the CORE connection: production
// supplies a different credentials file, and development a different user.
func ConnectKeys(opts Options) (*nats.Conn, error) {
	return Connect(opts)
}

// RouteAccounts returns a JetStream facade that preserves the existing bucket
// opener API while sending authority resources to keys and work resources to
// core. Both arguments are required to be non-nil. Handles returned by a routed
// opener remain bound to the selected account for their whole lifetime.
//
// Name-listing methods cannot select an account from an argument. Raw stream
// listers use core; KV and object-store listers use keys for held-state
// sweeping. The workspace sweeper receives core explicitly. Callers that need
// a different list use their direct account handle.
func RouteAccounts(core, keys jetstream.JetStream) jetstream.JetStream {
	return &accountRouter{JetStream: core, core: core, keys: keys}
}

type accountRouter struct {
	jetstream.JetStream
	core jetstream.JetStream
	keys jetstream.JetStream
}

var exactKeysBuckets = map[string]struct{}{
	KVControls: {}, KVAppCancels: {}, KVThreadEnds: {}, KVIssuers: {},
	"runs": {}, "runs_live": {}, "approvals": {}, "approvals_live": {},
	"cmdjournal": {}, "token_jti": {}, "caller_jti": {}, "ops_leases": {},
}

func isKeysBucket(bucket string) bool {
	bucket = strings.TrimPrefix(bucket, "KV_")
	bucket = strings.TrimPrefix(bucket, "OBJ_")
	if _, ok := exactKeysBuckets[bucket]; ok {
		return true
	}
	return strings.HasPrefix(bucket, "threadkeys-") ||
		strings.HasPrefix(bucket, "heldclaim-") || strings.HasPrefix(bucket, "held-")
}

func isKeysSubject(subject string) bool {
	parts := strings.Split(subject, ".")
	return len(parts) >= 2 && (parts[0] == "$KV" || parts[0] == "$O") && isKeysBucket(parts[1])
}

func (r *accountRouter) forBucket(bucket string) jetstream.JetStream {
	if isKeysBucket(bucket) {
		return r.keys
	}
	return r.core
}

func (r *accountRouter) forSubject(subject string) jetstream.JetStream {
	if isKeysSubject(subject) {
		return r.keys
	}
	return r.core
}

func (r *accountRouter) KeyValue(ctx context.Context, bucket string) (jetstream.KeyValue, error) {
	return r.forBucket(bucket).KeyValue(ctx, bucket)
}

func (r *accountRouter) CreateKeyValue(ctx context.Context, cfg jetstream.KeyValueConfig) (jetstream.KeyValue, error) {
	return r.forBucket(cfg.Bucket).CreateKeyValue(ctx, cfg)
}

func (r *accountRouter) UpdateKeyValue(ctx context.Context, cfg jetstream.KeyValueConfig) (jetstream.KeyValue, error) {
	return r.forBucket(cfg.Bucket).UpdateKeyValue(ctx, cfg)
}

func (r *accountRouter) CreateOrUpdateKeyValue(ctx context.Context, cfg jetstream.KeyValueConfig) (jetstream.KeyValue, error) {
	return r.forBucket(cfg.Bucket).CreateOrUpdateKeyValue(ctx, cfg)
}

func (r *accountRouter) DeleteKeyValue(ctx context.Context, bucket string) error {
	return r.forBucket(bucket).DeleteKeyValue(ctx, bucket)
}

// ConnForBucket selects the connection that serves bucket. Watchers whose
// JetStream may be an accountRouter must use it for their stale clock: CORE's
// health says nothing about a KEYS bucket, and vice versa.
func ConnForBucket(js jetstream.JetStream, bucket string) *nats.Conn {
	if routed, ok := js.(interface{ ConnForBucket(string) *nats.Conn }); ok {
		return routed.ConnForBucket(bucket)
	}
	return js.Conn()
}

func (r *accountRouter) ConnForBucket(bucket string) *nats.Conn {
	return r.forBucket(bucket).Conn()
}

func (r *accountRouter) KeyValueStoreNames(ctx context.Context) jetstream.KeyValueNamesLister {
	return r.keys.KeyValueStoreNames(ctx)
}

func (r *accountRouter) KeyValueStores(ctx context.Context) jetstream.KeyValueLister {
	return r.keys.KeyValueStores(ctx)
}

func (r *accountRouter) ObjectStore(ctx context.Context, bucket string) (jetstream.ObjectStore, error) {
	return r.forBucket(bucket).ObjectStore(ctx, bucket)
}

func (r *accountRouter) CreateObjectStore(ctx context.Context, cfg jetstream.ObjectStoreConfig) (jetstream.ObjectStore, error) {
	return r.forBucket(cfg.Bucket).CreateObjectStore(ctx, cfg)
}

func (r *accountRouter) UpdateObjectStore(ctx context.Context, cfg jetstream.ObjectStoreConfig) (jetstream.ObjectStore, error) {
	return r.forBucket(cfg.Bucket).UpdateObjectStore(ctx, cfg)
}

func (r *accountRouter) CreateOrUpdateObjectStore(ctx context.Context, cfg jetstream.ObjectStoreConfig) (jetstream.ObjectStore, error) {
	return r.forBucket(cfg.Bucket).CreateOrUpdateObjectStore(ctx, cfg)
}

func (r *accountRouter) DeleteObjectStore(ctx context.Context, bucket string) error {
	return r.forBucket(bucket).DeleteObjectStore(ctx, bucket)
}

func (r *accountRouter) ObjectStoreNames(ctx context.Context) jetstream.ObjectStoreNamesLister {
	return r.keys.ObjectStoreNames(ctx)
}

func (r *accountRouter) ObjectStores(ctx context.Context) jetstream.ObjectStoresLister {
	return r.keys.ObjectStores(ctx)
}

func (r *accountRouter) CreateStream(ctx context.Context, cfg jetstream.StreamConfig) (jetstream.Stream, error) {
	return r.forBucket(cfg.Name).CreateStream(ctx, cfg)
}

func (r *accountRouter) UpdateStream(ctx context.Context, cfg jetstream.StreamConfig) (jetstream.Stream, error) {
	return r.forBucket(cfg.Name).UpdateStream(ctx, cfg)
}

func (r *accountRouter) CreateOrUpdateStream(ctx context.Context, cfg jetstream.StreamConfig) (jetstream.Stream, error) {
	return r.forBucket(cfg.Name).CreateOrUpdateStream(ctx, cfg)
}

func (r *accountRouter) Stream(ctx context.Context, stream string) (jetstream.Stream, error) {
	return r.forBucket(stream).Stream(ctx, stream)
}

func (r *accountRouter) StreamNameBySubject(ctx context.Context, subject string) (string, error) {
	return r.forSubject(subject).StreamNameBySubject(ctx, subject)
}

func (r *accountRouter) DeleteStream(ctx context.Context, stream string) error {
	return r.forBucket(stream).DeleteStream(ctx, stream)
}

func (r *accountRouter) CreateOrUpdateConsumer(ctx context.Context, stream string, cfg jetstream.ConsumerConfig) (jetstream.Consumer, error) {
	return r.forBucket(stream).CreateOrUpdateConsumer(ctx, stream, cfg)
}

func (r *accountRouter) CreateConsumer(ctx context.Context, stream string, cfg jetstream.ConsumerConfig) (jetstream.Consumer, error) {
	return r.forBucket(stream).CreateConsumer(ctx, stream, cfg)
}

func (r *accountRouter) UpdateConsumer(ctx context.Context, stream string, cfg jetstream.ConsumerConfig) (jetstream.Consumer, error) {
	return r.forBucket(stream).UpdateConsumer(ctx, stream, cfg)
}

func (r *accountRouter) OrderedConsumer(ctx context.Context, stream string, cfg jetstream.OrderedConsumerConfig) (jetstream.Consumer, error) {
	return r.forBucket(stream).OrderedConsumer(ctx, stream, cfg)
}

func (r *accountRouter) Consumer(ctx context.Context, stream, consumer string) (jetstream.Consumer, error) {
	return r.forBucket(stream).Consumer(ctx, stream, consumer)
}

func (r *accountRouter) DeleteConsumer(ctx context.Context, stream, consumer string) error {
	return r.forBucket(stream).DeleteConsumer(ctx, stream, consumer)
}

func (r *accountRouter) PauseConsumer(ctx context.Context, stream, consumer string, until time.Time) (*jetstream.ConsumerPauseResponse, error) {
	return r.forBucket(stream).PauseConsumer(ctx, stream, consumer, until)
}

func (r *accountRouter) ResumeConsumer(ctx context.Context, stream, consumer string) (*jetstream.ConsumerPauseResponse, error) {
	return r.forBucket(stream).ResumeConsumer(ctx, stream, consumer)
}

func (r *accountRouter) ResetConsumer(ctx context.Context, stream, consumer string) (*jetstream.ConsumerResetResponse, error) {
	return r.forBucket(stream).ResetConsumer(ctx, stream, consumer)
}

func (r *accountRouter) ResetConsumerToSequence(ctx context.Context, stream, consumer string, seq uint64) (*jetstream.ConsumerResetResponse, error) {
	return r.forBucket(stream).ResetConsumerToSequence(ctx, stream, consumer, seq)
}

func (r *accountRouter) CreateOrUpdatePushConsumer(ctx context.Context, stream string, cfg jetstream.ConsumerConfig) (jetstream.PushConsumer, error) {
	return r.forBucket(stream).CreateOrUpdatePushConsumer(ctx, stream, cfg)
}

func (r *accountRouter) CreatePushConsumer(ctx context.Context, stream string, cfg jetstream.ConsumerConfig) (jetstream.PushConsumer, error) {
	return r.forBucket(stream).CreatePushConsumer(ctx, stream, cfg)
}

func (r *accountRouter) UpdatePushConsumer(ctx context.Context, stream string, cfg jetstream.ConsumerConfig) (jetstream.PushConsumer, error) {
	return r.forBucket(stream).UpdatePushConsumer(ctx, stream, cfg)
}

func (r *accountRouter) PushConsumer(ctx context.Context, stream, consumer string) (jetstream.PushConsumer, error) {
	return r.forBucket(stream).PushConsumer(ctx, stream, consumer)
}

func (r *accountRouter) Publish(ctx context.Context, subject string, payload []byte, opts ...jetstream.PublishOpt) (*jetstream.PubAck, error) {
	return r.forSubject(subject).Publish(ctx, subject, payload, opts...)
}

func (r *accountRouter) PublishMsg(ctx context.Context, msg *nats.Msg, opts ...jetstream.PublishOpt) (*jetstream.PubAck, error) {
	return r.forSubject(msg.Subject).PublishMsg(ctx, msg, opts...)
}

func (r *accountRouter) PublishAsync(subject string, payload []byte, opts ...jetstream.PublishOpt) (jetstream.PubAckFuture, error) {
	return r.forSubject(subject).PublishAsync(subject, payload, opts...)
}

func (r *accountRouter) PublishMsgAsync(msg *nats.Msg, opts ...jetstream.PublishOpt) (jetstream.PubAckFuture, error) {
	return r.forSubject(msg.Subject).PublishMsgAsync(msg, opts...)
}

func (r *accountRouter) PublishAsyncPending() int {
	return r.core.PublishAsyncPending() + r.keys.PublishAsyncPending()
}

func (r *accountRouter) PublishAsyncComplete() <-chan struct{} {
	done := make(chan struct{})
	go func() {
		<-r.core.PublishAsyncComplete()
		<-r.keys.PublishAsyncComplete()
		close(done)
	}()
	return done
}

func (r *accountRouter) CleanupPublisher() {
	r.core.CleanupPublisher()
	r.keys.CleanupPublisher()
}
