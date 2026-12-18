package appauth

import "testing"

// TestKVBackendOverflowFlag proves a change dropped because a subscriber's
// buffer is full sets the backend overflow flag and signals the overflow
// channel, while a delivered change does not.
func TestKVBackendOverflowFlag(t *testing.T) {
	b := &kvBackend{
		subs:       make(map[chan IssuerChange]struct{}),
		overflowCh: make(chan struct{}, 1),
	}
	ch := make(chan IssuerChange, 1)
	b.subs[ch] = struct{}{}

	b.publish(IssuerChange{Issuer: "iss-a"})
	select {
	case <-b.overflowCh:
		t.Fatal("overflow fired after a change was delivered")
	default:
	}
	if b.overflowed {
		t.Fatal("overflow flag set after a change was delivered")
	}

	b.publish(IssuerChange{Issuer: "iss-b"})
	select {
	case <-b.overflowCh:
	default:
		t.Fatal("overflow channel was not signaled after a dropped change")
	}
	if !b.overflowed {
		t.Fatal("overflow flag was not set after a dropped change")
	}
}
