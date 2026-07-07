"""
Unit tests for acso.transport.integrity.MessageIntegrityLayer.

Test IDs
--------
U-HMAC-01  seal() generates a non-empty HMAC
U-HMAC-02  verify() succeeds on an untouched message
U-HMAC-03  Changing payload causes IntegrityCheckFailed
U-HMAC-04  Changing security_mode causes IntegrityCheckFailed
U-HMAC-05  Changing sender causes IntegrityCheckFailed
U-HMAC-06  Changing disclosed_attributes causes IntegrityCheckFailed
U-HMAC-07  Changing timestamp causes IntegrityCheckFailed
U-HMAC-08  Using the wrong shared secret causes IntegrityCheckFailed
U-HMAC-09  Repeated verification succeeds without modifying state
U-HMAC-10  seal() returns a new ACSOMessage and leaves the original unchanged
"""

from __future__ import annotations

import dataclasses
import secrets

import pytest

from acso.core.exceptions import IntegrityCheckFailed
from acso.message.format import ACSOMessage, SecurityMode
from acso.transport.integrity import MessageIntegrityLayer


def _shared_secret() -> bytes:
    return secrets.token_bytes(32)


def _make_message(**overrides: object) -> ACSOMessage:
    defaults: dict[str, object] = dict(
        transaction_id="txn-" + secrets.token_hex(4),
        nonce=secrets.token_hex(16),
        timestamp_iso="2026-07-01T12:00:00+00:00",
        protocol_version="acso-v2",
        requester_id="hospital-agent-01",
        target_id="insurance-agent-01",
        task="eligibility_check",
        domain="medical",
        security_mode=SecurityMode.ZKP,
        secured_payload={},
        proof={},
    )
    defaults.update(overrides)
    return ACSOMessage(**defaults)  # type: ignore[arg-type]


def test_u_hmac_01_seal_generates_non_empty_hmac() -> None:
    """U-HMAC-01: seal() generates a non-empty HMAC."""
    sealed = MessageIntegrityLayer.seal(_make_message(), _shared_secret())
    assert sealed.hmac_tag
    assert len(sealed.hmac_tag) == 64
    int(sealed.hmac_tag, 16)


def test_u_hmac_02_verify_succeeds_on_untouched_message() -> None:
    """U-HMAC-02: verify() succeeds on an untouched message."""
    secret = _shared_secret()
    sealed = MessageIntegrityLayer.seal(_make_message(), secret)
    MessageIntegrityLayer.verify(sealed, secret)


def test_u_hmac_03_changing_payload_raises() -> None:
    """U-HMAC-03: Changing payload causes IntegrityCheckFailed."""
    secret = _shared_secret()
    sealed = MessageIntegrityLayer.seal(
        _make_message(secured_payload={"result": True}),
        secret,
    )
    tampered = dataclasses.replace(sealed, secured_payload={"result": False})

    with pytest.raises(IntegrityCheckFailed):
        MessageIntegrityLayer.verify(tampered, secret)


def test_u_hmac_04_changing_security_mode_raises() -> None:
    """U-HMAC-04: Changing security_mode causes IntegrityCheckFailed."""
    secret = _shared_secret()
    sealed = MessageIntegrityLayer.seal(
        _make_message(security_mode=SecurityMode.ZKP),
        secret,
    )
    tampered = dataclasses.replace(sealed, security_mode=SecurityMode.PLAIN)

    with pytest.raises(IntegrityCheckFailed):
        MessageIntegrityLayer.verify(tampered, secret)


def test_u_hmac_05_changing_sender_raises() -> None:
    """U-HMAC-05: Changing sender causes IntegrityCheckFailed."""
    secret = _shared_secret()
    sealed = MessageIntegrityLayer.seal(
        _make_message(requester_id="hospital-agent-01"),
        secret,
    )
    tampered = dataclasses.replace(sealed, requester_id="evil-agent")

    with pytest.raises(IntegrityCheckFailed):
        MessageIntegrityLayer.verify(tampered, secret)


def test_u_hmac_06_changing_disclosed_attributes_raises() -> None:
    """U-HMAC-06: Changing disclosed_attributes causes IntegrityCheckFailed."""
    secret = _shared_secret()
    sealed = MessageIntegrityLayer.seal(
        _make_message(
            security_mode=SecurityMode.SD,
            secured_payload={
                "disclosed_attributes": {"age": 35, "insurance_active": True},
            },
        ),
        secret,
    )
    tampered = dataclasses.replace(
        sealed,
        secured_payload={
            "disclosed_attributes": {"age": 99, "insurance_active": True},
        },
    )

    with pytest.raises(IntegrityCheckFailed):
        MessageIntegrityLayer.verify(tampered, secret)


def test_u_hmac_07_changing_timestamp_raises() -> None:
    """U-HMAC-07: Changing timestamp causes IntegrityCheckFailed."""
    secret = _shared_secret()
    sealed = MessageIntegrityLayer.seal(
        _make_message(timestamp_iso="2026-07-01T12:00:00+00:00"),
        secret,
    )
    tampered = dataclasses.replace(
        sealed,
        timestamp_iso="2099-01-01T00:00:00+00:00",
    )

    with pytest.raises(IntegrityCheckFailed):
        MessageIntegrityLayer.verify(tampered, secret)


def test_u_hmac_08_wrong_shared_secret_raises() -> None:
    """U-HMAC-08: Using the wrong shared secret causes IntegrityCheckFailed."""
    sealed = MessageIntegrityLayer.seal(_make_message(), _shared_secret())

    with pytest.raises(IntegrityCheckFailed):
        MessageIntegrityLayer.verify(sealed, _shared_secret())


def test_u_hmac_09_repeated_verification_is_idempotent() -> None:
    """U-HMAC-09: Repeated verification succeeds without modifying state."""
    secret = _shared_secret()
    sealed = MessageIntegrityLayer.seal(_make_message(), secret)
    original_tag = sealed.hmac_tag

    MessageIntegrityLayer.verify(sealed, secret)
    MessageIntegrityLayer.verify(sealed, secret)

    assert sealed.hmac_tag == original_tag


def test_u_hmac_10_seal_returns_new_message_without_mutating_original() -> None:
    """U-HMAC-10: seal() returns a new ACSOMessage and leaves the original unchanged."""
    secret = _shared_secret()
    original = _make_message()
    assert original.hmac_tag == ""

    sealed = MessageIntegrityLayer.seal(original, secret)

    assert sealed is not original
    assert original.hmac_tag == ""
    assert sealed.hmac_tag != ""
