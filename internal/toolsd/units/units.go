// Package units implements UnitsService from a fixed table of exact factors.
//
// There is no upstream: the factors are constants, so a conversion either
// answers exactly or refuses a cross-category pair. Temperature is the one
// category with offsets, and it is handled explicitly rather than through a
// scale factor.
package units

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1"
	"github.com/laenenai/agent-runtime/gen/go/laenenai/tools/v1/toolsv1mcp"
)

const (
	categoryLength      = "length"
	categoryMass        = "mass"
	categoryVolume      = "volume"
	categoryArea        = "area"
	categorySpeed       = "speed"
	categoryData        = "data size"
	categoryTemperature = "temperature"
)

// unit is one non-temperature unit: value in the category's base unit is
// Value * Factor.
type unit struct {
	category string
	factor   float64
}

// Service is the UnitsService implementation.
type Service struct{}

// New builds the service.
func New() *Service { return &Service{} }

var units = buildUnits()

func buildUnits() map[string]unit {
	table := make(map[string]unit)
	add := func(category string, factor float64, names ...string) {
		for _, name := range names {
			table[name] = unit{category: category, factor: factor}
		}
	}

	// Length, base metre.
	add(categoryLength, 1, "m", "meter", "meters", "metre", "metres")
	add(categoryLength, 1000, "km", "kilometer", "kilometers", "kilometre", "kilometres")
	add(categoryLength, 0.01, "cm", "centimeter", "centimeters", "centimetre", "centimetres")
	add(categoryLength, 0.001, "mm", "millimeter", "millimeters", "millimetre", "millimetres")
	add(categoryLength, 1609.344, "mi", "mile", "miles")
	add(categoryLength, 0.9144, "yd", "yard", "yards")
	add(categoryLength, 0.3048, "ft", "foot", "feet")
	add(categoryLength, 0.0254, "in", "inch", "inches")
	add(categoryLength, 1852, "nmi", "nauticalmile", "nauticalmiles")

	// Mass, base gram.
	add(categoryMass, 1000, "kg", "kilogram", "kilograms")
	add(categoryMass, 1, "g", "gram", "grams")
	add(categoryMass, 0.001, "mg", "milligram", "milligrams")
	add(categoryMass, 1e6, "t", "tonne", "tonnes")
	add(categoryMass, 453.59237, "lb", "lbs", "pound", "pounds")
	add(categoryMass, 28.349523125, "oz", "ounce", "ounces")

	// Volume, base litre.
	add(categoryVolume, 1, "l", "liter", "liters", "litre", "litres")
	add(categoryVolume, 0.001, "ml", "milliliter", "milliliters", "millilitre", "millilitres")
	add(categoryVolume, 1000, "m3", "cubicmeter", "cubicmeters")
	add(categoryVolume, 3.785411784, "gal", "gallon", "gallons")
	add(categoryVolume, 0.946352946, "qt", "quart", "quarts")
	add(categoryVolume, 0.473176473, "pt", "pint", "pints")
	add(categoryVolume, 0.2365882365, "cup", "cups")
	add(categoryVolume, 0.0295735295625, "floz", "fluidounce", "fluidounces")

	// Area, base square metre.
	add(categoryArea, 1, "m2", "sqm", "squaremeter", "squaremeters", "squaremetre", "squaremetres")
	add(categoryArea, 1e6, "km2", "sqkm", "squarekilometer", "squarekilometers")
	add(categoryArea, 0.0001, "cm2", "sqcm", "squarecentimeter", "squarecentimeters")
	add(categoryArea, 10000, "ha", "hectare", "hectares")
	add(categoryArea, 4046.8564224, "acre", "acres")
	add(categoryArea, 0.09290304, "ft2", "sqft", "squarefoot", "squarefeet")
	add(categoryArea, 0.00064516, "in2", "sqin", "squareinch", "squareinches")
	add(categoryArea, 2589988.110336, "mi2", "sqmi", "squaremile", "squaremiles")

	// Speed, base metre per second.
	add(categorySpeed, 1, "mps", "m/s", "meterspersecond", "metrespersecond")
	add(categorySpeed, 1000.0/3600.0, "kmh", "km/h", "kph", "kilometersperhour", "kilometresperhour")
	add(categorySpeed, 0.44704, "mph", "milesperhour")
	add(categorySpeed, 0.5144444444444445, "knot", "knots", "kn")
	add(categorySpeed, 0.3048, "fps", "ft/s", "feetpersecond")

	// Data size, base byte. SI prefixes are decimal; IEC prefixes are binary.
	add(categoryData, 1, "byte", "bytes", "b")
	add(categoryData, 0.125, "bit", "bits")
	add(categoryData, 1000, "kb", "kilobyte", "kilobytes")
	add(categoryData, 125, "kbit", "kilobit", "kilobits")
	add(categoryData, 1e6, "mb", "megabyte", "megabytes")
	add(categoryData, 125000, "mbit", "megabit", "megabits")
	add(categoryData, 1e9, "gb", "gigabyte", "gigabytes")
	add(categoryData, 125000000, "gbit", "gigabit", "gigabits")
	add(categoryData, 1e12, "tb", "terabyte", "terabytes")
	add(categoryData, 1024, "kib", "kibibyte", "kibibytes")
	add(categoryData, 1048576, "mib", "mebibyte", "mebibytes")
	add(categoryData, 1073741824, "gib", "gibibyte", "gibibytes")
	add(categoryData, 1099511627776, "tib", "tebibyte", "tebibytes")

	// Temperature units are named here so lookup finds them; the conversion
	// itself uses the explicit formulas below.
	for _, name := range []string{"c", "celsius", "f", "fahrenheit", "k", "kelvin"} {
		table[name] = unit{category: categoryTemperature}
	}
	return table
}

// Convert implements UnitsService.Convert.
func (s *Service) Convert(_ context.Context, req *connect.Request[v1.UnitsServiceConvertRequest]) (*connect.Response[v1.UnitsServiceConvertResponse], error) {
	value := req.Msg.GetValue()
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return nil, invalid("value must be finite")
	}
	from, err := lookup(req.Msg.GetFromUnit())
	if err != nil {
		return nil, err
	}
	to, err := lookup(req.Msg.GetToUnit())
	if err != nil {
		return nil, err
	}
	if from.category != to.category {
		return nil, invalid(fmt.Sprintf("cannot convert %s to %s: different categories", req.Msg.GetFromUnit(), req.Msg.GetToUnit()))
	}

	var converted float64
	if from.category == categoryTemperature {
		converted = convertTemperature(value, normalize(req.Msg.GetFromUnit()), normalize(req.Msg.GetToUnit()))
	} else {
		converted = value * from.factor / to.factor
	}
	return connect.NewResponse(&v1.UnitsServiceConvertResponse{
		Value:    converted,
		FromUnit: req.Msg.GetFromUnit(),
		ToUnit:   req.Msg.GetToUnit(),
	}), nil
}

func convertTemperature(value float64, from, to string) float64 {
	celsius := value
	switch from {
	case "f", "fahrenheit":
		celsius = (value - 32) * 5 / 9
	case "k", "kelvin":
		celsius = value - 273.15
	}
	switch to {
	case "f", "fahrenheit":
		return celsius*9/5 + 32
	case "k", "kelvin":
		return celsius + 273.15
	default:
		return celsius
	}
}

func lookup(raw string) (unit, error) {
	name := normalize(raw)
	u, ok := units[name]
	if !ok {
		return unit{}, invalid(fmt.Sprintf("unknown unit %q", raw))
	}
	return u, nil
}

func normalize(raw string) string {
	name := strings.ToLower(strings.TrimSpace(raw))
	name = strings.ReplaceAll(name, "°", "")
	name = strings.ReplaceAll(name, " ", "")
	name = strings.TrimSuffix(name, "s") // tolerate a casual plural, e.g. kilograms
	if _, ok := units[name]; ok {
		return name
	}
	// A plural of a multi-word unit keeps its trailing s in the table (e.g.
	// "miles per hour" is entered in both forms above), so fall back to the
	// untrimmed name when trimming found nothing.
	untrimmed := strings.ToLower(strings.TrimSpace(raw))
	untrimmed = strings.ReplaceAll(untrimmed, "°", "")
	untrimmed = strings.ReplaceAll(untrimmed, " ", "")
	return untrimmed
}

func invalid(reason string) error {
	return connect.NewError(connect.CodeInvalidArgument, errors.New(reason))
}

// MCP adapts the Connect implementation to the generated MCP server
// interface, so both endpoints run the same code.
func MCP(s *Service) toolsv1mcp.UnitsServiceServer { return mcpServer{s} }

type mcpServer struct{ *Service }

func (m mcpServer) Convert(ctx context.Context, req *v1.UnitsServiceConvertRequest) (*v1.UnitsServiceConvertResponse, error) {
	res, err := m.Service.Convert(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}
