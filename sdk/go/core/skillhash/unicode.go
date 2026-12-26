package skillhash

import (
	"sort"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/laenenai/agent-runtime/sdk/go/core/skillhash/ucd"
)

// category is the part of a code point's general category hash v1 acts on.
// The stdlib unicode package is Unicode 17.0.0, so the tables must come from
// the pinned 16.0.0 data instead.
type category uint8

const (
	categoryOther category = iota
	categoryCn
	categoryCc
	categoryCf
)

func categoryOf(r rune) category {
	switch {
	case inSpans(ucd.CnRanges, r):
		return categoryCn
	case inSpans(ucd.CcRanges, r):
		return categoryCc
	case inSpans(ucd.CfRanges, r):
		return categoryCf
	default:
		return categoryOther
	}
}

func inSpans(spans []ucd.Span, r rune) bool {
	i := sort.Search(len(spans), func(i int) bool { return spans[i].Hi >= r })
	return i < len(spans) && spans[i].Lo <= r
}

// foldKey is simple case folding of an NFC path, one code point at a time,
// with no renormalisation afterwards. It is not full folding: casefold() and
// Unicode's canonical caseless match are deliberately not used.
func foldKey(path string) string {
	var folded strings.Builder
	folded.Grow(len(path))
	for _, r := range path {
		folded.WriteRune(foldRune(r))
	}
	return folded.String()
}

func foldRune(r rune) rune {
	i := sort.Search(len(ucd.SimpleFolds), func(i int) bool { return ucd.SimpleFolds[i].From >= r })
	if i < len(ucd.SimpleFolds) && ucd.SimpleFolds[i].From == r {
		return ucd.SimpleFolds[i].To
	}
	return r
}

func isNFC(path string) bool {
	return norm.NFC.String(path) == path
}
