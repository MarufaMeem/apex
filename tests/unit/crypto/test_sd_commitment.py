"""
Unit tests for acso.crypto.selective_disclosure.commitment.

Covers salt generation, canonical value encoding, commitment computation,
and commitment verification.

Test IDs
--------
T-SD-COM-01  generate_salt returns 32 hex chars
T-SD-COM-02  generate_salt produces unique values on each call
T-SD-COM-03  canonical_value_bytes produces deterministic output
T-SD-COM-04  canonical_value_bytes handles dict with sort_keys
T-SD-COM-05  canonical_value_bytes handles nested types
T-SD-COM-06  compute_commitment returns 64 hex chars
T-SD-COM-07  compute_commitment is deterministic for same inputs
T-SD-COM-08  compute_commitment differs when salt changes
T-SD-COM-09  compute_commitment differs when key changes
T-SD-COM-10  compute_commitment differs when value changes
T-SD-COM-11  compute_commitment rejects short salt
T-SD-COM-12  compute_commitment rejects empty key
T-SD-COM-13  verify_commitment returns True for correct inputs
T-SD-COM-14  verify_commitment returns False for wrong value
T-SD-COM-15  verify_commitment returns False for wrong salt
T-SD-COM-16  verify_commitment returns False for wrong key
T-SD-COM-17  verify_commitment rejects malformed commitment
"""

from __future__ import annotations

import secrets

import pytest

from acso.crypto.selective_disclosure.commitment import (
    canonical_value_bytes,
    compute_commitment,
    generate_salt,
    verify_commitment,
)


# ================================================================== #
#  Salt generation                                                     #
# ================================================================== #


def test_generate_salt_length() -> None:
    """T-SD-COM-01: generate_salt returns exactly 32 hex chars."""
    for _ in range(10):
        salt = generate_salt()
        assert len(salt) == 32
        # Must be valid hex
        int(salt, 16)


def test_generate_salt_unique() -> None:
    """T-SD-COM-02: generate_salt produces unique values on each call."""
    salts = {generate_salt() for _ in range(100)}
    # With 128 bits of entropy, collision probability is negligible
    assert len(salts) == 100


# ================================================================== #
#  Canonical value bytes                                               #
# ================================================================== #


def test_canonical_value_bytes_deterministic() -> None:
    """T-SD-COM-03: canonical_value_bytes produces deterministic output."""
    val = {"b": 2, "a": 1}
    b1 = canonical_value_bytes(val)
    b2 = canonical_value_bytes(val)
    assert b1 == b2


def test_canonical_value_bytes_sorts_keys() -> None:
    """T-SD-COM-04: canonical_value_bytes sorts dict keys."""
    v1 = {"b": 2, "a": 1}
    v2 = {"a": 1, "b": 2}
    assert canonical_value_bytes(v1) == canonical_value_bytes(v2)
    assert canonical_value_bytes(v1) == b'{"a":1,"b":2}'


def test_canonical_value_bytes_nested() -> None:
    """T-SD-COM-05: canonical_value_bytes handles nested structures."""
    val = {"outer": {"z": 1, "a": 2}, "x": True}
    result = canonical_value_bytes(val)
    assert isinstance(result, bytes)
    # Should not raise; content includes nested JSON
    assert b"outer" in result


# ================================================================== #
#  Commitment computation                                              #
# ================================================================== #


def test_compute_commitment_returns_64_hex() -> None:
    """T-SD-COM-06: compute_commitment returns 64 hex chars."""
    salt = generate_salt()
    commitment = compute_commitment(salt, "age", 35)
    assert len(commitment) == 64
    int(commitment, 16)  # must be valid hex


def test_compute_commitment_deterministic() -> None:
    """T-SD-COM-07: compute_commitment is deterministic for same inputs."""
    salt = generate_salt()
    c1 = compute_commitment(salt, "insurance_active", True)
    c2 = compute_commitment(salt, "insurance_active", True)
    assert c1 == c2


def test_compute_commitment_different_salt() -> None:
    """T-SD-COM-08: compute_commitment differs when salt changes."""
    salt1 = generate_salt()
    salt2 = generate_salt()
    assert salt1 != salt2  # sanity check
    c1 = compute_commitment(salt1, "age", 35)
    c2 = compute_commitment(salt2, "age", 35)
    assert c1 != c2


def test_compute_commitment_different_key() -> None:
    """T-SD-COM-09: compute_commitment differs when key changes."""
    salt = generate_salt()
    c1 = compute_commitment(salt, "age", 35)
    c2 = compute_commitment(salt, "years_old", 35)
    assert c1 != c2


def test_compute_commitment_different_value() -> None:
    """T-SD-COM-10: compute_commitment differs when value changes."""
    salt = generate_salt()
    c1 = compute_commitment(salt, "age", 35)
    c2 = compute_commitment(salt, "age", 36)
    assert c1 != c2


def test_compute_commitment_rejects_short_salt() -> None:
    """T-SD-COM-11: compute_commitment rejects salt shorter than 32 chars."""
    with pytest.raises(ValueError, match="32 hex chars"):
        compute_commitment("ab" * 10, "age", 35)  # 20 chars


def test_compute_commitment_rejects_empty_key() -> None:
    """T-SD-COM-12: compute_commitment rejects empty key."""
    with pytest.raises(ValueError, match="key"):
        compute_commitment(generate_salt(), "", 35)


# ================================================================== #
#  Commitment verification                                             #
# ================================================================== #


def test_verify_commitment_correct_inputs() -> None:
    """T-SD-COM-13: verify_commitment returns True for correct inputs."""
    salt = generate_salt()
    value = {"insurance_active": True}
    commitment = compute_commitment(salt, "status", value)
    assert verify_commitment(commitment, salt, "status", value) is True


def test_verify_commitment_wrong_value() -> None:
    """T-SD-COM-14: verify_commitment returns False for wrong value."""
    salt = generate_salt()
    commitment = compute_commitment(salt, "age", 35)
    assert verify_commitment(commitment, salt, "age", 36) is False


def test_verify_commitment_wrong_salt() -> None:
    """T-SD-COM-15: verify_commitment returns False for wrong salt."""
    salt = generate_salt()
    wrong_salt = generate_salt()
    commitment = compute_commitment(salt, "age", 35)
    assert verify_commitment(commitment, wrong_salt, "age", 35) is False


def test_verify_commitment_wrong_key() -> None:
    """T-SD-COM-16: verify_commitment returns False for wrong key."""
    salt = generate_salt()
    commitment = compute_commitment(salt, "age", 35)
    assert verify_commitment(commitment, salt, "years", 35) is False


def test_verify_commitment_malformed_commitment() -> None:
    """T-SD-COM-17: verify_commitment rejects commitment not 64 chars."""
    salt = generate_salt()
    with pytest.raises(ValueError, match="64 hex chars"):
        verify_commitment("tooshort", salt, "age", 35)


# ================================================================== #
#  Cross-type value tests                                              #
# ================================================================== #


def test_commitment_with_bool_value() -> None:
    """Boolean values produce distinct commitments from integer 1/0."""
    salt = generate_salt()
    c_true = compute_commitment(salt, "flag", True)
    c_one = compute_commitment(salt, "flag", 1)
    # JSON: True → "true", 1 → "1" — distinct canonical forms
    assert c_true != c_one


def test_commitment_with_none_value() -> None:
    """None values are JSON-serialisable and produce a valid commitment."""
    salt = generate_salt()
    commitment = compute_commitment(salt, "optional_field", None)
    assert len(commitment) == 64
    assert verify_commitment(commitment, salt, "optional_field", None) is True


def test_commitment_with_list_value() -> None:
    """List values are committed deterministically."""
    salt = generate_salt()
    value = [1, 2, 3]
    commitment = compute_commitment(salt, "scores", value)
    assert verify_commitment(commitment, salt, "scores", value) is True
    # Different order → different JSON → different commitment
    assert not verify_commitment(commitment, salt, "scores", [3, 2, 1])


def test_commitment_with_float_value() -> None:
    """Float values round-trip through JSON without collision."""
    salt = generate_salt()
    commitment = compute_commitment(salt, "score", 0.95)
    assert verify_commitment(commitment, salt, "score", 0.95) is True
    assert not verify_commitment(commitment, salt, "score", 0.94) is True
