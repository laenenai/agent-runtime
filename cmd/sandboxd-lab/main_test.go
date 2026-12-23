package main

import (
	"testing"
	"time"
)

func TestPercentileUsesNearestRank(t *testing.T) {
	t.Parallel()

	samples := []time.Duration{4 * time.Second, time.Second, 3 * time.Second, 2 * time.Second}
	for _, tc := range []struct {
		name string
		p    float64
		want time.Duration
	}{
		{name: "p50", p: 0.50, want: 2 * time.Second},
		{name: "p99", p: 0.99, want: 4 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := percentile(samples, tc.p); got != tc.want {
				t.Errorf("percentile(%v) = %v, want %v", tc.p, got, tc.want)
			}
		})
	}
}

func TestPercentileEmpty(t *testing.T) {
	t.Parallel()
	if got := percentile(nil, 0.99); got != 0 {
		t.Fatalf("percentile(empty) = %v, want zero", got)
	}
}

func TestSpoolByteTotal(t *testing.T) {
	t.Parallel()
	if got := spoolByteTotal([]int64{128, 0, 512}); got != 640 {
		t.Fatalf("spoolByteTotal = %d, want 640", got)
	}
}
