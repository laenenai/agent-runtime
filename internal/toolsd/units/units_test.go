package units_test

import (
	"context"
	"math"
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1"
	"github.com/laenenai/agent-runtime/internal/toolsd/units"
)

func TestUnitsConvertTable(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		value    float64
		from, to string
		want     float64
	}{
		{name: "kilometres to metres", value: 1, from: "km", to: "m", want: 1000},
		{name: "miles to metres", value: 1, from: "mi", to: "m", want: 1609.344},
		{name: "feet to inches", value: 1, from: "ft", to: "in", want: 12},
		{name: "kilograms to grams", value: 1, from: "kg", to: "g", want: 1000},
		{name: "pounds to grams", value: 1, from: "lb", to: "g", want: 453.59237},
		{name: "litres to millilitres", value: 1, from: "l", to: "ml", want: 1000},
		{name: "hectares to square metres", value: 1, from: "ha", to: "m2", want: 10000},
		{name: "kilometres per hour to metres per second", value: 36, from: "kmh", to: "mps", want: 10},
		{name: "mebibytes to bytes", value: 1, from: "mib", to: "byte", want: 1048576},
		{name: "celsius to fahrenheit", value: 0, from: "c", to: "f", want: 32},
		{name: "celsius to kelvin", value: 0, from: "c", to: "k", want: 273.15},
		{name: "fahrenheit to celsius", value: 212, from: "f", to: "c", want: 100},
	}
	s := units.New()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, err := s.Convert(context.Background(), connect.NewRequest(&v1.UnitsServiceConvertRequest{
				Value:    tc.value,
				FromUnit: tc.from,
				ToUnit:   tc.to,
			}))
			if err != nil {
				t.Fatalf("Convert: %v", err)
			}
			tolerance := 1e-9 * math.Max(1, math.Abs(tc.want))
			if diff := math.Abs(res.Msg.Value - tc.want); diff > tolerance {
				t.Errorf("%v %s = %v %s, want %v (diff %v)", tc.value, tc.from, res.Msg.Value, tc.to, tc.want, diff)
			}
		})
	}
}

func TestUnitsRejectsCrossCategory(t *testing.T) {
	t.Parallel()
	s := units.New()
	_, err := s.Convert(context.Background(), connect.NewRequest(&v1.UnitsServiceConvertRequest{
		Value:    1,
		FromUnit: "km",
		ToUnit:   "kg",
	}))
	if got, want := connect.CodeOf(err), connect.CodeInvalidArgument; got != want {
		t.Fatalf("code = %v, want %v (err %v)", got, want, err)
	}
}
