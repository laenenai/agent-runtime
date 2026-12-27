package domain_test

import (
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/apphost/domain"
)

func TestCanonicalTime(t *testing.T) {
	zone := time.FixedZone("test", 5*60*60+30*60)
	input := time.Date(2026, 12, 27, 3, 4, 5, 123456789, zone)
	want := time.Date(2026, 12, 26, 21, 34, 5, 123456000, time.UTC)
	if got := domain.CanonicalTime(input); !got.Equal(want) || got.Location() != time.UTC {
		t.Errorf("CanonicalTime() = %v (%v), want %v UTC", got, got.Location(), want)
	}
}
