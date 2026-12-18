#!/usr/bin/env python3
"""Reference JCS profile for kin-skills-v1 (README §9.1, §11.1).

  python3 -I jcs.py canon < input.json     print the canonical form, or REFUSED: <code>
  python3 -I jcs.py action <tool> < arguments.json   print the action hash v1

RFC 8785 (JSON Canonicalization Scheme), with this contract's input rules:
- the input is UTF-8 I-JSON: no duplicate keys (duplicate_key), no lone
  surrogates (lone_surrogate), no NaN or Infinity (invalid_json);
- every number whose WRITTEN value has a magnitude above 2^53, and every
  number that is not finite as a double, is refused (unsafe_number): two
  such values could hash the same after parsing as doubles;
- arrays and objects nested deeper than 64 are refused (too_deep), before
  any other rule but UTF-8 validity.
Standard library only.
"""
import decimal
import hashlib
import json
import sys

SAFE = decimal.Decimal(2 ** 53)
CODES = ("invalid_json", "duplicate_key", "lone_surrogate", "unsafe_number", "too_deep")


class Refused(Exception):
    def __init__(self, code, detail=""):
        assert code in CODES, code
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def _number(text):
    try:
        exact = decimal.Decimal(text)
    except decimal.InvalidOperation:
        # An exponent beyond Decimal's MAX_EMAX (about 10^18) cannot be read:
        # invalid_json, as before.
        raise Refused("invalid_json", text)
    # copy_abs() and the comparison apply no context, so an exponent above the
    # default context's Emax (999999) no longer raises decimal.Overflow: it is
    # valid JSON outside I-JSON's safe range, so unsafe_number. A tiny
    # magnitude (a large negative exponent) is not refused: it reads as the
    # double 0 and canonicalises to "0", as before.
    try:
        too_big = exact.copy_abs() > SAFE
    except decimal.Overflow:
        raise Refused("unsafe_number", text)
    if too_big:
        raise Refused("unsafe_number", text)
    x = float(text)
    if x != x or x in (float("inf"), float("-inf")):
        raise Refused("unsafe_number", text)
    return x


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise Refused("duplicate_key", repr(k))
        out[k] = v
    return out


def _bad_constant(name):
    raise Refused("invalid_json", name)


def _check_strings(v):
    if isinstance(v, str):
        if any(0xD800 <= ord(c) <= 0xDFFF for c in v):
            raise Refused("lone_surrogate")
    elif isinstance(v, dict):
        for k, x in v.items():
            _check_strings(k)
            _check_strings(x)
    elif isinstance(v, list):
        for x in v:
            _check_strings(x)


MAX_DEPTH = 64


def _check_depth(text):
    """Refuse arrays and objects, counted outside strings, nested deeper than
    MAX_DEPTH (a bare scalar has depth 0, "[]" depth 1). It runs before
    parsing, so the refusal does not depend on where else the input breaks a
    rule."""
    depth = 0
    in_string = escaped = False
    for c in text:
        if in_string:
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif c in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise Refused("too_deep")
        elif c in "]}":
            depth -= 1


def parse(data):
    """data: UTF-8 bytes of one JSON value."""
    try:
        text = data.decode("utf-8", errors="strict")
        _check_depth(text)
        v = json.loads(text, object_pairs_hook=_pairs, parse_int=_number,
                       parse_float=_number, parse_constant=_bad_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise Refused("invalid_json", str(e))
    _check_strings(v)
    return v


def _num(x):
    """ECMAScript Number.prototype.toString (RFC 8785 §3.2.2.3)."""
    if x == 0:
        return "0"
    if x < 0:
        return "-" + _num(-x)
    sign, digits, exp = decimal.Decimal(repr(x)).as_tuple()   # shortest round-trip digits
    ds = "".join(map(str, digits)).rstrip("0")
    exp += len(digits) - len(ds)
    k = len(ds)
    n = exp + k
    if k <= n <= 21:
        return ds + "0" * (n - k)
    if 0 < n <= 21:
        return ds[:n] + "." + ds[n:]
    if -6 < n <= 0:
        return "0." + "0" * (-n) + ds
    e = n - 1
    m = ds[0] + ("." + ds[1:] if k > 1 else "")
    return m + "e" + ("+" if e > 0 else "-") + str(abs(e))


_ESC = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _str(s):
    out = ['"']
    for c in s:
        if c in _ESC:
            out.append(_ESC[c])
        elif ord(c) < 0x20:
            out.append("\\u%04x" % ord(c))
        else:
            out.append(c)
    out.append('"')
    return "".join(out)


def _ser(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, float):
        return _num(v)
    if isinstance(v, str):
        return _str(v)
    if isinstance(v, list):
        return "[" + ",".join(_ser(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: k.encode("utf-16-be"))   # UTF-16 code units
        return "{" + ",".join(_str(k) + ":" + _ser(v[k]) for k in keys) + "}"
    raise TypeError(type(v))


def canonical(data):
    """UTF-8 bytes in, canonical UTF-8 bytes out."""
    return _ser(parse(data)).encode("utf-8")


def action_hash(tool, arguments_json):
    args = parse(arguments_json)
    if not isinstance(args, dict):
        raise Refused("invalid_json", "arguments must be an object")
    body = _ser({"v": 1.0, "tool": tool, "arguments": args}).encode("utf-8")
    return "sha256:" + hashlib.sha256(body).hexdigest()


def main():
    data = sys.stdin.buffer.read()
    try:
        if sys.argv[1:2] == ["canon"]:
            sys.stdout.write(canonical(data).decode("utf-8") + "\n")
        elif len(sys.argv) == 3 and sys.argv[1] == "action":
            print(action_hash(sys.argv[2], data))
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except Refused as e:
        print(f"REFUSED: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
