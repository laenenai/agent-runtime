// Package memblob is the cgo-free in-memory reference blob.Store. The
// blobtest suite is the authoritative definition of its behavior.
package memblob

import (
	"context"
	"errors"
	"sync"

	"github.com/laenenai/agent-runtime/apphost/blob"
)

var errInvalidKey = errors.New("apphost/blob/memblob: invalid key")

// Store is a fresh isolated in-memory object store.
type Store struct {
	mu      sync.RWMutex
	objects map[blob.Key][]byte
	gets    int
}

// New returns an empty store.
func New() *Store {
	return &Store{objects: map[blob.Key][]byte{}}
}

// Put stores data under k unless an object is already there: the first
// writer wins and the existing bytes are left as they are.
func (s *Store) Put(_ context.Context, k blob.Key, data []byte) error {
	if k == (blob.Key{}) {
		return errInvalidKey
	}
	if len(data) > blob.MaxBundleBytes {
		return blob.ErrTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.objects[k]; ok {
		return nil
	}
	s.objects[k] = append([]byte(nil), data...)
	return nil
}

// Get returns the bytes under k and counts every call, including refused
// ones: the count is how many times delivery read the store.
func (s *Store) Get(_ context.Context, k blob.Key) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gets++
	if k == (blob.Key{}) {
		return nil, errInvalidKey
	}
	data, ok := s.objects[k]
	if !ok {
		return nil, blob.ErrNotFound
	}
	if len(data) > blob.MaxBundleBytes {
		return nil, blob.ErrTooLarge
	}
	return append([]byte(nil), data...), nil
}

// Ping reports that the store is reachable.
func (s *Store) Ping(context.Context) error { return nil }

// Replace overwrites the object under k without the Put rules, bypassing
// the size bound and first-writer-wins. It is a test hook for tampering and
// for the suite's raw writer.
func (s *Store) Replace(k blob.Key, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.objects[k] = append([]byte(nil), data...)
}

// Gets returns how many Get calls the store has served.
func (s *Store) Gets() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.gets
}
