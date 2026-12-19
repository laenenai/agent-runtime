"""JSON Canonicalization Scheme (RFC 8785) with the app-runtime-v1 profile.

Input is UTF-8 I-JSON: duplicate object members, lone surrogates and non-JSON
input are refused. A number whose written magnitude exceeds 2^53, or that is
not finite as a double, is refused with ``unsafe_number``. Arrays and objects
nested deeper than 64 are refused with ``too_deep`` before any other rule but
UTF-8 validity.
"""

from __future__ import annotations

import decimal
import hashlib
import json
import math
from typing import Any, NoReturn

SAFE = decimal.Decimal(2**53)
CODES = ("invalid_json", "duplicate_key", "lone_surrogate", "unsafe_number", "too_deep")


class JcsError(ValueError):
    """A refusal of the contract's JCS profile; its code is the rule name."""

    def __init__(self, code: str) -> None:
        if code not in CODES:
            raise ValueError("unknown JCS refusal code")
        self.code = code
        super().__init__(code)


Refused = JcsError


def _number(text: str) -> float:
    try:
        exact = decimal.Decimal(text)
    except decimal.InvalidOperation as exc:
        raise JcsError("invalid_json") from exc
    # copy_abs() and the comparison apply no decimal context, so an exponent
    # above the default context's Emax (999999) is unsafe_number, not a
    # decimal.Overflow crash (contract Fix R-1, matching reference/jcs.py).
    try:
        too_big = exact.copy_abs() > SAFE
    except decimal.Overflow as exc:
        raise JcsError("unsafe_number") from exc
    if too_big:
        raise JcsError("unsafe_number")
    try:
        value = float(text)
    except (ValueError, OverflowError) as exc:
        raise JcsError("unsafe_number") from exc
    if value != value or value in (float("inf"), float("-inf")):
        raise JcsError("unsafe_number")
    return value


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise JcsError("duplicate_key")
        out[key] = value
    return out


def _bad_constant(_name: str) -> NoReturn:
    raise JcsError("invalid_json")


def _check_strings(value: Any) -> None:
    if isinstance(value, str):
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise JcsError("lone_surrogate")
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_strings(key)
            _check_strings(item)
    elif isinstance(value, list):
        for item in value:
            _check_strings(item)


MAX_DEPTH = 64


def _check_depth(text: str) -> None:
    """Refuse arrays and objects, counted outside strings, nested deeper than
    MAX_DEPTH (a bare scalar has depth 0, "[]" depth 1), before parsing."""
    depth = 0
    in_string = escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise JcsError("too_deep")
        elif ch in "]}":
            depth -= 1


def parse(data: bytes | str) -> Any:
    """Parse one UTF-8 JSON value under the contract's input rules."""
    try:
        text = data.decode("utf-8", errors="strict") if isinstance(data, bytes) else data
    except UnicodeDecodeError as exc:
        raise JcsError("invalid_json") from exc
    _check_depth(text)
    try:
        value = json.loads(
            text,
            object_pairs_hook=_pairs,
            parse_int=_number,
            parse_float=_number,
            parse_constant=_bad_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise JcsError("invalid_json") from exc
    _check_strings(value)
    return value


def _num(value: float) -> str:
    """ECMAScript Number.prototype.toString (RFC 8785 §3.2.2.3)."""
    if value == 0:
        return "0"
    if value < 0:
        return "-" + _num(-value)
    sign, digits, exponent = decimal.Decimal(repr(value)).as_tuple()
    assert isinstance(exponent, int)
    digit_list = [str(d) for d in digits]
    ds = "".join(digit_list).rstrip("0")
    exponent += len(digit_list) - len(ds)
    k = len(ds)
    n = exponent + k
    if k <= n <= 21:
        return ds + "0" * (n - k)
    if 0 < n <= 21:
        return ds[:n] + "." + ds[n:]
    if -6 < n <= 0:
        return "0." + "0" * (-n) + ds
    e = n - 1
    mantissa = ds[0] + ("." + ds[1:] if k > 1 else "")
    return mantissa + "e" + ("+" if e > 0 else "-") + str(abs(e))


_ESC = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def _str(value: str) -> str:
    out = ['"']
    for ch in value:
        if ch in _ESC:
            out.append(_ESC[ch])
        elif ord(ch) < 0x20:
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _ser(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return _num(float(value))
    if isinstance(value, str):
        return _str(value)
    if isinstance(value, list):
        return "[" + ",".join(_ser(item) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: str(k).encode("utf-16-be"))
        return "{" + ",".join(_str(str(k)) + ":" + _ser(value[k]) for k in keys) + "}"
    raise JcsError("invalid_json")


def _validate(value: Any) -> None:
    if value is None or isinstance(value, (bool, str)):
        if isinstance(value, str):
            _check_strings(value)
        return
    if isinstance(value, (int, float)):
        if isinstance(value, float):
            if not math.isfinite(value):
                raise JcsError("invalid_json")
            if abs(value) > 2**53:
                raise JcsError("unsafe_number")
        elif abs(value) > 2**53:
            raise JcsError("unsafe_number")
        return
    if isinstance(value, list):
        for item in value:
            _validate(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise JcsError("invalid_json")
            _check_strings(key)
            _validate(item)
        return
    raise JcsError("invalid_json")


def canonicalize(data: bytes | str) -> bytes:
    """Return the RFC 8785 canonical UTF-8 bytes of one JSON value."""
    return _ser(parse(data)).encode("utf-8")


def canonicalize_value(value: object) -> bytes:
    """Canonicalize an already-parsed Python value under the same profile."""
    _validate(value)
    return _ser(value).encode("utf-8")


def sha256_prefix(data: bytes) -> str:
    """Return ``sha256:`` plus the lowercase hex SHA-256 of data."""
    return "sha256:" + hashlib.sha256(data).hexdigest()
