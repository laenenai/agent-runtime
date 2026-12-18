// Package core implements the app-runtime-v1 signing core: JCS, the messages,
// inputs and outputs digests, the action hash and the app, tenancy and person
// key derivations, as pure functions with no I/O.
//
// Canonicalize implements the JSON Canonicalization Scheme (RFC 8785) with the
// app-runtime-v1 profile of the contract (README §9.1). The input must be
// UTF-8 I-JSON: duplicate object members, lone surrogates and non-JSON input
// are refused. A number whose written magnitude exceeds 2^53, or that is not
// finite as a double, is refused. Arrays and objects nested deeper than
// MaxDepth are refused before any other rule but UTF-8 validity. One error
// sentinel names each refusal.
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
	ErrTooDeep       = errors.New("too_deep")
)

// MaxDepth is the deepest nesting of arrays and objects the profile accepts
// (README §9.1): a bare scalar has depth 0, "[]" depth 1.
const MaxDepth = 64

// maxSafe is 2^53, the largest magnitude the profile accepts.
var maxSafe = new(big.Rat).SetInt64(1 << 53)

// The reference classifies a number with Python's decimal.Decimal before
// comparing it with 2^53. Decimal accepts a stored exponent down to MIN_ETINY
// and an adjusted exponent (stored exponent + significant digits - 1) up to
// MAX_EMAX; beyond those bounds it raises InvalidOperation, which the
// reference reports as invalid_json. math/big's decimal reader refuses
// exponents above ±1,000,000, so numbers outside that range are classified
// here instead of being handed to it.
var (
	maxDecimalEmax  = big.NewInt(999999999999999999)
	minDecimalEtiny = big.NewInt(-1999999999999999997)
	maxRatExponent  = big.NewInt(1_000_000)
	minRatExponent  = big.NewInt(-1_000_000)
	safeDigitsCount = big.NewInt(16) // len(maxSafeDigits)
)

const maxSafeDigits = "9007199254740992" // 2^53

// Canonicalize returns the RFC 8785 canonical form of v.
func Canonicalize(v []byte) ([]byte, error) {
	if !utf8.Valid(v) {
		return nil, ErrInvalidJSON
	}
	if err := checkDepth(v); err != nil {
		return nil, err
	}
	return canonicalizeChecked(v)
}

// canonicalizeChecked canonicalizes valid UTF-8 whose depth the caller has
// already bounded. ActionHash uses it for the {"v","tool","arguments"}
// wrapper, which adds one level the profile's limit does not count.
func canonicalizeChecked(v []byte) ([]byte, error) {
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

// checkDepth refuses input whose arrays and objects, counted outside
// strings, nest deeper than MaxDepth. It runs before parsing, so the refusal
// does not depend on where else the input breaks a rule, and the recursive
// parser never goes deeper than MaxDepth.
func checkDepth(v []byte) error {
	depth := 0
	inString, escaped := false, false
	for _, c := range v {
		switch {
		case inString:
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
		case c == '"':
			inString = true
		case c == '[' || c == '{':
			depth++
			if depth > MaxDepth {
				return ErrTooDeep
			}
		case c == ']' || c == '}':
			depth--
		}
	}
	return nil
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
	digits, effExp, zero, ok := splitNumberToken(tok)
	if !ok {
		return nil, ErrInvalidJSON
	}
	if zero {
		return []byte("0"), nil
	}
	if magnitudeExceedsSafe(digits, effExp) {
		return nil, ErrUnsafeNumber
	}
	if effExp.Cmp(maxRatExponent) > 0 || effExp.Cmp(minRatExponent) < 0 {
		// Outside math/big's decimal exponent range. The value is already
		// known to be safe (zero and unsafe values were handled above), so it
		// is tiny and ParseFloat reads it without constructing a giant Rat.
		return formatFloatToken(tok)
	}
	written, ok := new(big.Rat).SetString(tok)
	if !ok {
		return nil, ErrInvalidJSON
	}
	if written.Abs(written).Cmp(maxSafe) > 0 {
		return nil, ErrUnsafeNumber
	}
	return formatFloatToken(tok)
}

func formatFloatToken(tok string) ([]byte, error) {
	f, err := strconv.ParseFloat(tok, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return nil, ErrInvalidJSON
	}
	if math.IsInf(f, 0) || math.IsNaN(f) {
		return nil, ErrUnsafeNumber
	}
	return []byte(formatNumber(f)), nil
}

// splitNumberToken returns the significant digits of tok's mantissa (leading
// zeros removed), the exponent as Decimal stores it (written exponent minus
// fractional digits), whether the value is zero, and whether Decimal could
// parse the exponent at all.
func splitNumberToken(tok string) (digits string, effExp *big.Int, zero, ok bool) {
	mant := tok
	if mant[0] == '-' {
		mant = mant[1:]
	}
	expText := ""
	if i := strings.IndexAny(mant, "eE"); i >= 0 {
		expText = mant[i+1:]
		mant = mant[:i]
	}
	fracLen := 0
	if dot := strings.IndexByte(mant, '.'); dot >= 0 {
		fracLen = len(mant) - dot - 1
		mant = mant[:dot] + mant[dot+1:]
	}
	digits = strings.TrimLeft(mant, "0")
	effExp = new(big.Int)
	if expText != "" {
		if _, set := effExp.SetString(expText, 10); !set {
			return "", nil, false, false
		}
	}
	effExp.Sub(effExp, big.NewInt(int64(fracLen)))

	// Decimal's string parser accepts a stored exponent down to MIN_ETINY and
	// an adjusted exponent up to MAX_EMAX. For zero, Decimal keeps a single
	// digit (0), so the digit count is one.
	sigLen := len(digits)
	if sigLen == 0 {
		sigLen = 1
	}
	adjusted := new(big.Int).Add(effExp, big.NewInt(int64(sigLen-1)))
	if adjusted.Cmp(maxDecimalEmax) > 0 || effExp.Cmp(minDecimalEtiny) < 0 {
		return "", nil, false, false
	}
	return digits, effExp, len(digits) == 0, true
}

// magnitudeExceedsSafe reports whether |digits × 10^effExp| is greater than
// 2^53. digits has no leading zeros and is non-empty. Both bounds are compared
// as digit strings, so an exponent of 10^18 never allocates a huge integer.
func magnitudeExceedsSafe(digits string, effExp *big.Int) bool {
	d := len(digits)
	if effExp.Sign() >= 0 {
		if effExp.Cmp(safeDigitsCount) > 0 {
			return true
		}
		e := int(effExp.Int64())
		total := d + e
		if total != len(maxSafeDigits) {
			return total > len(maxSafeDigits)
		}
		for i := 0; i < len(maxSafeDigits); i++ {
			c := byte('0')
			if i < d {
				c = digits[i]
			}
			if c != maxSafeDigits[i] {
				return c > maxSafeDigits[i]
			}
		}
		return false
	}

	// effExp is negative: compare digits against 2^53 × 10^k, k = -effExp.
	kBig := new(big.Int).Neg(effExp)
	if !kBig.IsInt64() {
		return false
	}
	k64 := kBig.Int64()
	if k64 >= int64(d) {
		// digits < 10^d <= 10^k, so the value is below 1.
		return false
	}
	k := int(k64)
	thresholdDigits := len(maxSafeDigits) + k
	if d != thresholdDigits {
		return d > thresholdDigits
	}
	// Same digit count: compare with 2^53 followed by k zeros.
	for i := 0; i < len(maxSafeDigits); i++ {
		if digits[i] != maxSafeDigits[i] {
			return digits[i] > maxSafeDigits[i]
		}
	}
	for i := len(maxSafeDigits); i < d; i++ {
		if digits[i] != '0' {
			return true
		}
	}
	return false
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
