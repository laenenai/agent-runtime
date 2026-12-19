package apigw

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

const (
	// watchLeaseOpTimeout bounds each lease KV call.
	watchLeaseOpTimeout = 2 * time.Second
	// watchLeaseHeartbeat is how often an open WatchRun stream renews its lease
	// before the bucket TTL expires it.
	watchLeaseHeartbeat = natsx.WatchLeaseTTL / 3
)

// watchLease is one WatchRun stream's claim on its run. The value in the
// watch-leases KV bucket is a random stream id; a newer stream overwrites it and
// the old stream's watcher closes with CodeAborted.
type watchLease struct {
	kv        jetstream.KeyValue
	key       string
	id        string
	rev       uint64
	watcher   jetstream.KeyWatcher
	heartbeat time.Duration
	stop      context.CancelFunc
	done      chan struct{}
	lost      chan struct{}
	lostOne   sync.Once
}

// watchLeaseKey names the lease key for one run: "<tenant key>.<run>". Both
// parts are validated before they reach the KV key.
func watchLeaseKey(tk tenancy.Key, runID string) (string, error) {
	if tk.IsZero() {
		return "", fmt.Errorf("apigw: watch lease tenant key: %w", tenancy.ErrInvalidKey)
	}
	if _, err := tenancy.ParseKey(tk.String()); err != nil {
		return "", fmt.Errorf("apigw: watch lease tenant key: %w", err)
	}
	if !natsx.ValidID(runID) {
		return "", fmt.Errorf("apigw: watch lease run: %w", natsx.ErrInvalidID)
	}
	return tk.String() + "." + runID, nil
}

// newWatchStreamID returns a fresh random lease value. It is never logged.
func newWatchStreamID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("apigw: watch stream id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// acquireWatchLease writes this stream's random id to the run's lease key and
// starts watching it. The newest Put wins: every other stream's watcher sees a
// different value (or a delete marker) and closes. The heartbeat renews the key
// while the stream is open.
func acquireWatchLease(ctx context.Context, js jetstream.JetStream, tk tenancy.Key, runID string) (*watchLease, error) {
	if js == nil {
		return nil, errors.New("apigw: jetstream is required")
	}
	key, err := watchLeaseKey(tk, runID)
	if err != nil {
		return nil, err
	}
	kv, err := js.KeyValue(ctx, natsx.KVWatchLeases)
	if err != nil {
		return nil, fmt.Errorf("apigw: open watch lease bucket: %w", err)
	}
	id, err := newWatchStreamID()
	if err != nil {
		return nil, err
	}
	opCtx, cancel := context.WithTimeout(ctx, watchLeaseOpTimeout)
	rev, err := kv.Put(opCtx, key, []byte(id))
	cancel()
	if err != nil {
		return nil, fmt.Errorf("apigw: write watch lease: %w", err)
	}
	watcher, err := kv.Watch(ctx, key)
	if err != nil {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.WithoutCancel(ctx), watchLeaseOpTimeout)
		_ = kv.Delete(cleanupCtx, key, jetstream.LastRevision(rev))
		cleanupCancel()
		return nil, fmt.Errorf("apigw: watch watch lease: %w", err)
	}
	heartbeat := watchLeaseHeartbeat
	statusCtx, statusCancel := context.WithTimeout(ctx, watchLeaseOpTimeout)
	if status, statErr := kv.Status(statusCtx); statErr == nil && status.Config().TTL > 0 {
		heartbeat = status.Config().TTL / 3
	}
	statusCancel()
	if heartbeat <= 0 {
		heartbeat = watchLeaseHeartbeat
	}
	monitorCtx, stop := context.WithCancel(ctx)
	lease := &watchLease{
		kv:        kv,
		key:       key,
		id:        id,
		rev:       rev,
		watcher:   watcher,
		heartbeat: heartbeat,
		stop:      stop,
		done:      make(chan struct{}),
		lost:      make(chan struct{}),
	}
	go lease.monitor(monitorCtx)
	return lease, nil
}

// Lost is closed as soon as a newer stream replaces this lease or the key is
// deleted.
func (l *watchLease) Lost() <-chan struct{} { return l.lost }

// markLost closes Lost once.
func (l *watchLease) markLost() {
	l.lostOne.Do(func() { close(l.lost) })
}

// monitor watches the lease key and renews the lease on a heartbeat until the
// stream ends or the lease is lost.
func (l *watchLease) monitor(ctx context.Context) {
	defer close(l.done)
	defer func() { _ = l.watcher.Stop() }()
	ticker := time.NewTicker(l.heartbeat)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case entry, ok := <-l.watcher.Updates():
			if !ok {
				l.markLost()
				return
			}
			if entry == nil {
				continue
			}
			if entry.Operation() != jetstream.KeyValuePut || string(entry.Value()) != l.id {
				l.markLost()
				return
			}
		case <-ticker.C:
			opCtx, cancel := context.WithTimeout(ctx, watchLeaseOpTimeout)
			rev, err := l.kv.Update(opCtx, l.key, []byte(l.id), l.rev)
			cancel()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				l.markLost()
				return
			}
			l.rev = rev
		}
	}
}

// Close stops the watcher and heartbeat, then deletes this stream's lease if it
// still owns the key. A lease already replaced by a newer stream is left alone.
func (l *watchLease) Close(ctx context.Context) {
	l.stop()
	<-l.done
	deleteCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), watchLeaseOpTimeout)
	defer cancel()
	if err := l.kv.Delete(deleteCtx, l.key, jetstream.LastRevision(l.rev)); err != nil {
		// The key was replaced or already expired; its new owner or the TTL
		// governs it now.
		return
	}
}
