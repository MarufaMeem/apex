"""
ACSO v2 — Selective Disclosure commitment primitives.

Low-level cryptographic helpers for per-attribute salt-hash commitments.
Used internally by SelectiveDisclosureEngine (engine.py) and SDVerifier
(verifier.py).  Not part of the public SD package API.

Commitment formula
------------------
For an attribute with name ``key`` and value ``value``:

    canonical_value = json.dumps(value, sort_keys=True, separators=(',', ':'))
    pre_image       = salt.encode() + b"|" + key.encode() + b"|" + canonical_value.encode()
    commitment      = hashlib.sha256(pre_image).hexdigest()   # 64 hex chars

The "|" separator is encoded as a literal byte between components so that
no two distinct (salt, key, value) triples can produce the same pre-image.

Salt generation
---------------
Each call to ``generate_salt()`` returns 32 lowercase hex chars produced
by ``secrets.token_hex(16)`` — 128 bits of CSPRNG entropy.

Security notes
--------------
- Binding the ``key`` in the pre-image prevents attribute-swapping: an
  adversary cannot reuse proof(age=35) as proof(insurance_active=35).
- Canonical JSON (sort_keys, no whitespace) ensures determinism across
  Python dict iteration orders and float repr differences.
- The verifier recomputes this commitment from the transmitted (value, salt);
  any modification to either causes the SHA-256 to diverge.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from typing import Any

# "|" as bytes — separates pre-image components
_SEPARATOR: bytes = b"|"


def generate_salt() -> str:
    """
    Generate a fresh per-attribute salt.

    Returns
    -------
    str
        32 lowercase hex characters (128 bits) produced by
        ``secrets.token_hex(16)``.  Each call returns a cryptographically
        independent value.
    """
    return secrets.token_hex(16)


def canonical_value_bytes(value: Any) -> bytes:
    """
    Produce a canonical byte encoding of an attribute value.

    Uses ``json.dumps`` with ``sort_keys=True`` and no extra whitespace so
    that the encoding is deterministic regardless of Python dict ordering or
    float representation.

    Parameters
    ----------
    value : Any
        The attribute value.  Must be JSON-serialisable.

    Returns
    -------
    bytes
        UTF-8 encoded canonical JSON representation.

    Raises
    ------
    TypeError
        If ``value`` is not JSON-serialisable.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def compute_commitment(salt: str, key: str, value: Any) -> str:
    """
    Compute the SHA-256 commitment for a single (key, value) pair.

    Pre-image:
        salt.encode() + b"|" + key.encode() + b"|" + canonical_json(value).encode()

    Parameters
    ----------
    salt : str
        32 hex chars (produced by ``generate_salt()``).
    key : str
        Attribute name (e.g. ``"insurance_active"``).
    value : Any
        Attribute value.

    Returns
    -------
    str
        64 lowercase hex chars — SHA-256 hash of the pre-image.

    Raises
    ------
    ValueError
        If ``salt`` is not exactly 32 hex characters.
    TypeError
        If ``value`` is not JSON-serialisable.
    """
    if len(salt) != 32:
        raise ValueError(
            f"salt must be exactly 32 hex chars, got {len(salt)}"
        )
    if not key:
        raise ValueError("key must not be empty")

    pre_image = (
        salt.encode()
        + _SEPARATOR
        + key.encode()
        + _SEPARATOR
        + canonical_value_bytes(value)
    )
    return hashlib.sha256(pre_image).hexdigest()


def verify_commitment(commitment: str, salt: str, key: str, value: Any) -> bool:
    """
    Verify that ``commitment`` matches ``compute_commitment(salt, key, value)``.

    Uses constant-time comparison (``hmac.compare_digest``) to prevent
    timing oracle attacks on the commitment check.

    Parameters
    ----------
    commitment : str
        The 64 hex char commitment to check (from OpeningProof).
    salt : str
        The 32 hex char salt (from OpeningProof).
    key : str
        The attribute name.
    value : Any
        The disclosed attribute value.

    Returns
    -------
    bool
        True if the commitment matches; False otherwise.

    Raises
    ------
    ValueError
        If ``commitment`` is not 64 hex chars or ``salt`` is not 32 hex chars.
    """
    import hmac as _hmac  # local import to avoid shadowing at module level

    if len(commitment) != 64:
        raise ValueError(
            f"commitment must be exactly 64 hex chars, got {len(commitment)}"
        )
    expected = compute_commitment(salt, key, value)
    return _hmac.compare_digest(commitment, expected)
