"""App, tenancy and person key derivations (README §12d.2)."""

from __future__ import annotations

import hashlib


def _length_prefixed(part: str) -> bytes:
    try:
        data = part.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("utf-8") from exc
    return len(data).to_bytes(4, "big") + data


def _derive_key(prefix: str, domain: str, *parts: str) -> str:
    digest = hashlib.sha256()
    digest.update(_length_prefixed(domain))
    for part in parts:
        digest.update(_length_prefixed(part))
    return prefix + digest.hexdigest()[:32]


def app_key(iss: str) -> str:
    """Return the app key ``ap_…`` of an issuer."""
    return _derive_key("ap_", "issuer", iss)


def tenancy_key(iss: str, tenant: str) -> str:
    """Return the tenancy key ``tn_…`` of an issuer and tenant."""
    return _derive_key("tn_", "tenant", iss, tenant)


def person_key(tk: str, sub: str) -> str:
    """Return the person key ``ps_…`` of a tenancy key and subject."""
    return _derive_key("ps_", "person", tk, sub)
