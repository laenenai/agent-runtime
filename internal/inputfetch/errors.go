package inputfetch

import "fmt"

// Kind classifies a refused input. The API maps it to a Connect code; a caller
// never needs the underlying cause, which is deliberately dropped.
type Kind int

const (
	// KindInvalid is a name, URL, count or hash that fails validation.
	KindInvalid Kind = iota
	// KindHostNotAllowed is a URL whose host is not in INPUT_URL_HOSTS.
	KindHostNotAllowed
	// KindRefused is a 3xx, 400, 401, 403 or 404 from storage: the link was
	// refused or has expired.
	KindRefused
	// KindTooLarge is a body or Content-Length over the per-file or per-request
	// byte limit.
	KindTooLarge
	// KindHashMismatch is content whose SHA-256 is not the one the caller named.
	KindHashMismatch
	// KindUnavailable is a timeout, a 5xx, a transport failure or a storage
	// failure.
	KindUnavailable
	// KindUndecryptable is age ciphertext the runtime cannot open.
	KindUndecryptable
)

// String names the kind for diagnostics. The names carry no URL or content.
func (k Kind) String() string {
	switch k {
	case KindInvalid:
		return "invalid"
	case KindHostNotAllowed:
		return "host_not_allowed"
	case KindRefused:
		return "refused"
	case KindTooLarge:
		return "too_large"
	case KindHashMismatch:
		return "hash_mismatch"
	case KindUnavailable:
		return "unavailable"
	case KindUndecryptable:
		return "undecryptable"
	default:
		return "unknown"
	}
}

// Error is the only error type this package returns. It names the file and
// the kind, and nothing else: the presigned URL is a bearer credential, so it
// never appears in an error chain, a log line or an event. The underlying
// cause is dropped rather than wrapped, because a *url.Error from net/http
// embeds the whole URL.
type Error struct {
	File string
	Kind Kind

	// detail refines KindInvalid only; it is a fixed phrase, never a value
	// from the request.
	detail string
	// limit is the byte budget a KindTooLarge refusal names.
	limit int64
}

// Error renders one of the messages in the design's error table, always
// prefixed with the file's name.
func (e *Error) Error() string {
	switch e.Kind {
	case KindInvalid:
		detail := e.detail
		if detail == "" {
			detail = "invalid input"
		}
		return fmt.Sprintf("input %q: %s", e.File, detail)
	case KindHostNotAllowed:
		return fmt.Sprintf("input %q: host not allowed", e.File)
	case KindRefused:
		return fmt.Sprintf("input %q: the link was refused or has expired", e.File)
	case KindTooLarge:
		limit := e.limit
		if limit <= 0 {
			limit = defaultMaxBytes
		}
		return fmt.Sprintf("input %q: larger than %s", e.File, humanBytes(limit))
	case KindHashMismatch:
		return fmt.Sprintf("input %q: content does not match sha256", e.File)
	case KindUnavailable:
		return fmt.Sprintf("input %q: could not be downloaded", e.File)
	case KindUndecryptable:
		return fmt.Sprintf("input %q: cannot be decrypted", e.File)
	default:
		return fmt.Sprintf("input %q: invalid input", e.File)
	}
}

// humanBytes renders the limits the design states in whole units (100 MiB,
// 500 MiB, 2m's byte equivalents in tests) without a spurious decimal.
func humanBytes(n int64) string {
	const (
		kib = int64(1 << 10)
		mib = int64(1 << 20)
	)
	switch {
	case n >= mib && n%mib == 0:
		return fmt.Sprintf("%d MiB", n/mib)
	case n >= kib && n%kib == 0:
		return fmt.Sprintf("%d KiB", n/kib)
	default:
		return fmt.Sprintf("%d bytes", n)
	}
}
