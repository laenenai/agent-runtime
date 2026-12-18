package heldstate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nats-io/nats.go/jetstream"
)

// Sweep removes held-state objects past HeldUntil + 3600 seconds and every
// claim marker whose object is gone. It returns the number of objects and claim
// markers removed. An object that is already unreadable is left for the bucket
// TTL rather than guessed at.
func (s *Store) Sweep(ctx context.Context, now time.Time) (int, error) {
	infos, err := s.objects.List(ctx)
	if errors.Is(err, jetstream.ErrNoObjectsFound) {
		infos = nil
	} else if err != nil {
		return 0, fmt.Errorf("heldstate: list objects: %w", err)
	}
	removed := 0
	for _, info := range infos {
		if info == nil || info.Deleted {
			continue
		}
		at, run, ok := parseObjectName(info.Name)
		if !ok {
			continue
		}
		st, err := s.readState(ctx, info.Name, at, run)
		if errors.Is(err, ErrExpired) {
			continue
		}
		if err != nil {
			return removed, err
		}
		if now.Unix() <= st.HeldUntil+sweepGraceSeconds {
			continue
		}
		if err := s.objects.Delete(ctx, info.Name); err != nil &&
			!errors.Is(err, jetstream.ErrObjectNotFound) {
			return removed, fmt.Errorf("heldstate: delete expired object: %w", err)
		}
		removed++
	}

	keys, err := s.claims.Keys(ctx)
	if errors.Is(err, jetstream.ErrNoKeysFound) {
		keys = nil
	} else if err != nil {
		return removed, fmt.Errorf("heldstate: list claims: %w", err)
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
			return removed, fmt.Errorf("heldstate: check object for claim: %w", err)
		}
		if err := s.claims.Purge(ctx, key); err != nil &&
			!errors.Is(err, jetstream.ErrKeyNotFound) &&
			!errors.Is(err, jetstream.ErrKeyDeleted) {
			return removed, fmt.Errorf("heldstate: purge orphaned claim: %w", err)
		}
		removed++
	}
	return removed, nil
}

func parseObjectName(name string) (string, string, bool) {
	at, run, ok := strings.Cut(name, "/")
	if !ok || !validObjectParts(at, run) {
		return "", "", false
	}
	return at, run, true
}

func validObjectParts(at, run string) bool {
	if checkID("thread", at) != nil || checkID("run", run) != nil {
		return false
	}
	return true
}
