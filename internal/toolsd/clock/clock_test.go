package clock_test

import (
	"context"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1"
	"github.com/laenenai/agent-runtime/internal/toolsd/clock"
)

// fakeHolidays answers with a fixed set of dates and records the years asked
// for.
type fakeHolidays struct {
	dates map[string][]string
	years []int
}

func (f *fakeHolidays) Dates(_ context.Context, country string, year int) ([]string, error) {
	f.years = append(f.years, year)
	return f.dates[country+"/"+strconv.Itoa(year)], nil
}

func newService(t *testing.T, holidays clock.Holidays) *clock.Service {
	t.Helper()
	return clock.New(clock.Config{
		Holidays: holidays,
		Now:      func() time.Time { return time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC) },
	})
}

func TestTimeConvertDST(t *testing.T) {
	t.Parallel()
	s := newService(t, &fakeHolidays{})

	res, err := s.Convert(context.Background(), connect.NewRequest(&v1.ClockServiceConvertRequest{
		Time:         "2026-03-29T01:30:00Z",
		FromTimezone: "UTC",
		ToTimezone:   "Europe/Berlin",
	}))
	if err != nil {
		t.Fatalf("Convert: %v", err)
	}
	if got, want := res.Msg.Time, "2026-03-29T03:30:00+02:00"; got != want {
		t.Errorf("time = %q, want %q", got, want)
	}
	if got, want := res.Msg.TimeOfDay, "03:30:00"; got != want {
		t.Errorf("time of day = %q, want %q", got, want)
	}
	if got, want := res.Msg.Date, "2026-03-29"; got != want {
		t.Errorf("date = %q, want %q", got, want)
	}
}

func TestAddBusinessDaysSkipsHolidays(t *testing.T) {
	t.Parallel()
	holidays := &fakeHolidays{dates: map[string][]string{
		// Friday 2026-01-16 plus one business day would be Monday 2026-01-19,
		// but that is a public holiday, so the answer is Tuesday.
		"US/2026": {"2026-01-01", "2026-01-19"},
	}}
	s := newService(t, holidays)

	res, err := s.AddBusinessDays(context.Background(), connect.NewRequest(&v1.AddBusinessDaysRequest{
		Date:        "2026-01-16",
		Days:        1,
		CountryCode: "US",
	}))
	if err != nil {
		t.Fatalf("AddBusinessDays: %v", err)
	}
	if got, want := res.Msg.Date, "2026-01-20"; got != want {
		t.Errorf("date = %q, want %q", got, want)
	}
	if got, want := res.Msg.Weekday, "Tuesday"; got != want {
		t.Errorf("weekday = %q, want %q", got, want)
	}
}
