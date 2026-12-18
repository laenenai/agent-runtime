package heldstate

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/nats-io/nats.go/jetstream"
)

// Sweep removes held-state objects past HeldUntil + 3600 seconds and every
// claim marker whose object is gone. It returns the number of objects and claim
// markers removed. HeldUntil comes from the object metadata, so sweeping does
// not decrypt every state; an object without a well-formed held_until is left
// for the bucket TTL rather than guessed at.
func (s *Store) Sweep(ctx context.Context, now time.Time) (int, error) {
	infos, err := s.objects.List(ctx)
	if errors.Is(err, jetstream.ErrNoObjectsFound) {
		infos = nil
	} else if err != nil {
		return 0, unavailable(err)
	}
	removed := 0
	for _, info := range infos {
		if info == nil || info.Deleted {
			continue
		}
		heldUntil, ok := parseHeldUntil(info.Metadata[metadataHeldUntil])
		if !ok {
			continue
		}
		if now.Unix() <= heldUntil+sweepGraceSeconds {
			continue
		}
		if err := s.objects.Delete(ctx, info.Name); err != nil &&
			!errors.Is(err, jetstream.ErrObjectNotFound) {
			return removed, unavailable(err)
		}
		removed++
	}

	keys, err := s.claims.Keys(ctx)
	if errors.Is(err, jetstream.ErrNoKeysFound) {
		keys = nil
	} else if err != nil {
		return removed, unavailable(err)
	}
	for _, key := range keys {
		at, run, ok := strings.Cut(key, ".")
		if !ok || !validObjectParts(at, run) {
			continue
		}
		name := at + "/" + run
		if _, err := s.objects.GetInfo(ctx, name); err == nil {
			continue
		} else if !errors.Is(err, jetstream.ErrObjectNotFound) {
			return removed, unavailable(err)
		}
		if err := s.claims.Purge(ctx, key); err != nil &&
			!errors.Is(err, jetstream.ErrKeyNotFound) &&
			!errors.Is(err, jetstream.ErrKeyDeleted) {
			return removed, unavailable(err)
		}
		removed++
	}
	return removed, nil
}

func validObjectParts(at, run string) bool {
	if checkID("thread", at) != nil || checkID("run", run) != nil {
		return false
	}
	return true
}
