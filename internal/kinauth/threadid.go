package kinauth

import (
	"crypto/sha256"
	"encoding/hex"
)

// internalThreadIDBytes is how much of the digest the internal id keeps. The
// prefix makes the result 61 characters, inside every key and subject limit the
// runtime has, and keeps 232 bits of the digest.
const internalThreadIDBytes = 58

// ValidThreadID reports whether kinThread has the contract's shape for Kin's
// opaque thread id (README §2.3): at most 128 characters from
// [A-Za-z0-9._:-]. The same values are valid in a signed payload but not in a
// Restate key or NATS subject, so no handler may use them as one.
func ValidThreadID(kinThread string) bool {
	return contractIDRE.MatchString(kinThread)
}

// InternalThreadID maps a signed (iss, thread) pair to the id the runtime uses
// as a Restate key, NATS subject token and bucket key. Kin's own id may contain
// '.' and ':' and may be 128 characters long, none of which is safe in those
// places.
//
// The mapping is deterministic, so a retry and a later update address the same
// object, and it separates issuers, so two Kin deployments that reuse a thread
// id cannot collide. The NUL separator keeps ("ab", "c") and ("a", "bc")
// distinct.
//
// Telemetry that needs a thread id uses this value, never Kin's raw id: the
// raw id must not appear in a log line, span, metric label or error string.
func InternalThreadID(iss, kinThread string) string {
	sum := sha256.Sum256([]byte(iss + "\x00" + kinThread))
	return "kt_" + hex.EncodeToString(sum[:])[:internalThreadIDBytes]
}
