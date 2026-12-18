// Package core implements the app-runtime-v1 signing core: JCS, the messages,
// inputs and outputs digests, the action hash and the app, tenancy and person
// key derivations, as pure functions with no I/O.
//
// Canonicalize implements the JSON Canonicalization Scheme (RFC 8785) with the
// app-runtime-v1 profile of the contract (README §9.1). The input must be
// UTF-8 I-JSON: duplicate object members, lone surrogates and non-JSON input
// are refused. A number whose written magnitude exceeds 2^53, or that is not
// finite as a double, is refused. One error sentinel names each refusal.
package core

import (
	"bytes"
	"errors"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Refusal sentinels. Canonicalize returns one of these, unwrapped.
var (
	ErrInvalidJSON   = errors.New("invalid_json")
	ErrDuplicateKey  = errors.New("duplicate_key")
	ErrLoneSurrogate = errors.New("lone_surrogate")
	ErrUnsafeNumber  = errors.New("unsafe_number")
)

// maxSafe is 2^53, the largest magnitude the profile accepts.
var maxSafe = new(big.Rat).SetInt64(1 << 53)

// Canonicalize returns the RFC 8785 canonical form of v.
func Canonicalize(v []byte) ([]byte, error) {
	if !utf8.Valid(v) {
		return nil, ErrInvalidJSON
	}
	p := parser{data: v}
	p.skipSpace()
	out, err := p.value()
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	if p.pos != len(p.data) {
		return nil, ErrInvalidJSON
	}
	return out, nil
}

type parser struct {
	data []byte
	pos  int
}

func (p *parser) skipSpace() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) value() ([]byte, error) {
	if p.pos >= len(p.data) {
		return nil, ErrInvalidJSON
	}
	switch c := p.data[p.pos]; {
	case c == '{':
		return p.object()
	case c == '[':
		return p.array()
	case c == '"':
		s, err := p.string()
		if err != nil {
			return nil, err
		}
		return appendString(nil, s), nil
	case c == 't':
		return p.literal("true")
	case c == 'f':
		return p.literal("false")
	case c == 'n':
		return p.literal("null")
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	default:
		return nil, ErrInvalidJSON
	}
}

func (p *parser) literal(want string) ([]byte, error) {
	if !bytes.HasPrefix(p.data[p.pos:], []byte(want)) {
		return nil, ErrInvalidJSON
	}
	p.pos += len(want)
	return []byte(want), nil
}

type member struct {
	key   string
	value []byte
}

func (p *parser) object() ([]byte, error) {
	p.pos++ // '{'
	p.skipSpace()
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return []byte("{}"), nil
	}
	members := make([]member, 0, 8)
	seen := make(map[string]struct{})
	for {
		p.skipSpace()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return nil, ErrInvalidJSON
		}
		key, err := p.string()
		if err != nil {
			return nil, err
		}
		if _, dup := seen[key]; dup {
			return nil, ErrDuplicateKey
		}
		seen[key] = struct{}{}
		p.skipSpace()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, ErrInvalidJSON
		}
		p.pos++
		p.skipSpace()
		value, err := p.value()
		if err != nil {
			return nil, err
		}
		members = append(members, member{key: key, value: value})
		p.skipSpace()
		if p.pos >= len(p.data) {
			return nil, ErrInvalidJSON
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return encodeObject(members), nil
		default:
			return nil, ErrInvalidJSON
		}
	}
}

func encodeObject(members []member) []byte {
	sort.Slice(members, func(i, j int) bool {
		return lessUTF16(members[i].key, members[j].key)
	})
	out := make([]byte, 0, 64)
	out = append(out, '{')
	for i, m := range members {
		if i > 0 {
			out = append(out, ',')
		}
		out = appendString(out, m.key)
		out = append(out, ':')
		out = append(out, m.value...)
	}
	return append(out, '}')
}

func (p *parser) array() ([]byte, error) {
	p.pos++ // '['
	p.skipSpace()
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return []byte("[]"), nil
	}
	out := make([]byte, 0, 64)
	out = append(out, '[')
	for i := 0; ; i++ {
		p.skipSpace()
		value, err := p.value()
		if err != nil {
			return nil, err
		}
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, value...)
		p.skipSpace()
		if p.pos >= len(p.data) {
			return nil, ErrInvalidJSON
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return append(out, ']'), nil
		default:
			return nil, ErrInvalidJSON
		}
	}
}

func (p *parser) string() (string, error) {
	p.pos++ // opening '"'
	var b strings.Builder
	for {
		if p.pos >= len(p.data) {
			return "", ErrInvalidJSON
		}
		c := p.data[p.pos]
		switch {
		case c == '"':
			p.pos++
			return b.String(), nil
		case c == '\\':
			p.pos++
			if p.pos >= len(p.data) {
				return "", ErrInvalidJSON
			}
			switch p.data[p.pos] {
			case '"':
				b.WriteByte('"')
				p.pos++
			case '\\':
				b.WriteByte('\\')
				p.pos++
			case '/':
				b.WriteByte('/')
				p.pos++
			case 'b':
				b.WriteByte('\b')
				p.pos++
			case 'f':
				b.WriteByte('\f')
				p.pos++
			case 'n':
				b.WriteByte('\n')
				p.pos++
			case 'r':
				b.WriteByte('\r')
				p.pos++
			case 't':
				b.WriteByte('\t')
				p.pos++
			case 'u':
				p.pos++
				if err := p.unicodeEscape(&b); err != nil {
					return "", err
				}
			default:
				return "", ErrInvalidJSON
			}
		case c < 0x20:
			return "", ErrInvalidJSON
		default:
			r, size := utf8.DecodeRune(p.data[p.pos:])
			if r == utf8.RuneError && size == 1 {
				return "", ErrInvalidJSON
			}
			b.Write(p.data[p.pos : p.pos+size])
			p.pos += size
		}
	}
}

// unicodeEscape decodes one \uXXXX escape, joining a surrogate pair. p.pos is
// at the first hex digit.
func (p *parser) unicodeEscape(b *strings.Builder) error {
	u, err := p.hex4()
	if err != nil {
		return err
	}
	switch {
	case u >= 0xD800 && u <= 0xDBFF:
		if p.pos+1 >= len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
			return ErrLoneSurrogate
		}
		p.pos += 2
		lo, err := p.hex4()
		if err != nil {
			return err
		}
		if lo < 0xDC00 || lo > 0xDFFF {
			return ErrLoneSurrogate
		}
		b.WriteRune(utf16.DecodeRune(rune(u), rune(lo)))
		return nil
	case u >= 0xDC00 && u <= 0xDFFF:
		return ErrLoneSurrogate
	default:
		b.WriteRune(rune(u))
		return nil
	}
}

func (p *parser) hex4() (rune, error) {
	if p.pos+4 > len(p.data) {
		return 0, ErrInvalidJSON
	}
	var u rune
	for i := 0; i < 4; i++ {
		c := p.data[p.pos+i]
		var d rune
		switch {
		case c >= '0' && c <= '9':
			d = rune(c - '0')
		case c >= 'a' && c <= 'f':
			d = rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = rune(c-'A') + 10
		default:
			return 0, ErrInvalidJSON
		}
		u = u*16 + d
	}
	p.pos += 4
	return u, nil
}

const hexDigits = "0123456789abcdef"

// appendString re-emits s with only the escapes RFC 8785 requires.
func appendString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	for _, r := range s {
		switch r {
		case '"':
			dst = append(dst, '\\', '"')
		case '\\':
			dst = append(dst, '\\', '\\')
		case '\b':
			dst = append(dst, '\\', 'b')
		case '\f':
			dst = append(dst, '\\', 'f')
		case '\n':
			dst = append(dst, '\\', 'n')
		case '\r':
			dst = append(dst, '\\', 'r')
		case '\t':
			dst = append(dst, '\\', 't')
		default:
			if r < 0x20 {
				dst = append(dst, '\\', 'u', '0', '0', hexDigits[r>>4], hexDigits[r&0xf])
			} else {
				dst = utf8.AppendRune(dst, r)
			}
		}
	}
	return append(dst, '"')
}

// lessUTF16 orders strings by UTF-16 code units, as RFC 8785 requires.
func lessUTF16(a, b string) bool {
	au := utf16.Encode([]rune(a))
	bu := utf16.Encode([]rune(b))
	for i := 0; i < len(au) && i < len(bu); i++ {
		if au[i] != bu[i] {
			return au[i] < bu[i]
		}
	}
	return len(au) < len(bu)
}

func (p *parser) number() ([]byte, error) {
	start := p.pos
	if p.data[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.data) {
		return nil, ErrInvalidJSON
	}
	switch c := p.data[p.pos]; {
	case c == '0':
		p.pos++
	case c >= '1' && c <= '9':
		p.pos = p.digits(p.pos)
	default:
		return nil, ErrInvalidJSON
	}
	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		p.pos++
		if p.pos >= len(p.data) || !isDigit(p.data[p.pos]) {
			return nil, ErrInvalidJSON
		}
		p.pos = p.digits(p.pos)
	}
	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.pos++
		}
		if p.pos >= len(p.data) || !isDigit(p.data[p.pos]) {
			return nil, ErrInvalidJSON
		}
		p.pos = p.digits(p.pos)
	}
	return canonicalNumber(string(p.data[start:p.pos]))
}

func (p *parser) digits(pos int) int {
	for pos < len(p.data) && isDigit(p.data[pos]) {
		pos++
	}
	return pos
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func canonicalNumber(tok string) ([]byte, error) {
	written, ok := new(big.Rat).SetString(tok)
	if !ok {
		return nil, ErrInvalidJSON
	}
	if written.Abs(written).Cmp(maxSafe) > 0 {
		return nil, ErrUnsafeNumber
	}
	f, err := strconv.ParseFloat(tok, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return nil, ErrInvalidJSON
	}
	if math.IsInf(f, 0) || math.IsNaN(f) {
		return nil, ErrUnsafeNumber
	}
	return []byte(formatNumber(f)), nil
}

// formatNumber follows ECMAScript's Number::toString, which RFC 8785 mandates.
func formatNumber(f float64) string {
	if f == 0 {
		return "0"
	}
	neg := math.Signbit(f)
	if neg {
		f = -f
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	e := strings.IndexByte(s, 'e')
	exp, err := strconv.Atoi(s[e+1:])
	if err != nil {
		exp = 0
	}
	digits := s[:e]
	if dot := strings.IndexByte(digits, '.'); dot >= 0 {
		digits = digits[:dot] + digits[dot+1:]
	}
	k := len(digits)
	n := exp + 1

	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}
	switch {
	case k <= n && n <= 21:
		b.WriteString(digits)
		b.WriteString(strings.Repeat("0", n-k))
	case 0 < n && n <= 21:
		b.WriteString(digits[:n])
		b.WriteByte('.')
		b.WriteString(digits[n:])
	case -6 < n && n <= 0:
		b.WriteString("0.")
		b.WriteString(strings.Repeat("0", -n))
		b.WriteString(digits)
	default:
		b.WriteByte(digits[0])
		if k > 1 {
			b.WriteByte('.')
			b.WriteString(digits[1:])
		}
		b.WriteByte('e')
		if n-1 >= 0 {
			b.WriteByte('+')
		} else {
			b.WriteByte('-')
		}
		b.WriteString(strconv.Itoa(abs(n - 1)))
	}
	return b.String()
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
