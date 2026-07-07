"""
Unit tests for acso.transport.nonce.NonceManager.

Test IDs
--------
U-NONCE-01  generate() returns 64-character lowercase hex
U-NONCE-02  Two generated nonces are different
U-NONCE-03  consume() accepts a fresh nonce
U-NONCE-04  Consuming the same nonce twice raises ReplayDetected
U-NONCE-05  Expired timestamp raises MessageExpired
U-NONCE-06  Future timestamp beyond skew raises MessageExpired
U-NONCE-07  Malformed nonce raises validation exception
U-NONCE-08  consume() records nonce only after successful validation
U-NONCE-09  Thread safety sanity check: multiple unique nonces consumed
U-NONCE-10  Replay detection remains correct after many successful consumes
"""

from __future__ import annotations

import secrets
import threading
from datetime import datetime, timedelta, timezone

import pytest

from acso.core.exceptions import InvalidNonceError, MessageExpired, ReplayDetected
from acso.transport.nonce import NonceManager


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def test_u_nonce_01_generate_returns_64_lowercase_hex() -> None:
    """U-NONCE-01: generate() returns 64-character lowercase hex."""
    manager = NonceManager()
    nonce = manager.generate()
    assert len(nonce) == 64
    assert nonce == nonce.lower()
    int(nonce, 16)


def test_u_nonce_02_two_generated_nonces_differ() -> None:
    """U-NONCE-02: Two generated nonces are different."""
    manager = NonceManager()
    assert manager.generate() != manager.generate()


def test_u_nonce_03_consume_accepts_fresh_nonce() -> None:
    """U-NONCE-03: consume() accepts a fresh nonce."""
    manager = NonceManager()
    nonce = manager.generate()
    manager.consume(nonce, _utc_now())


def test_u_nonce_04_replay_raises_replay_detected() -> None:
    """U-NONCE-04: Consuming the same nonce twice raises ReplayDetected."""
    manager = NonceManager()
    nonce = manager.generate()
    timestamp = _utc_now()
    manager.consume(nonce, timestamp)

    with pytest.raises(ReplayDetected) as exc_info:
        manager.consume(nonce, timestamp)
    assert exc_info.value.nonce == nonce


def test_u_nonce_05_expired_timestamp_raises_message_expired() -> None:
    """U-NONCE-05: Expired timestamp raises MessageExpired."""
    manager = NonceManager(max_clock_skew_seconds=300)
    nonce = manager.generate()
    expired = _utc_now() - timedelta(seconds=301)

    with pytest.raises(MessageExpired) as exc_info:
        manager.consume(nonce, expired)
    assert exc_info.value.nonce == nonce


def test_u_nonce_06_future_timestamp_beyond_skew_raises_message_expired() -> None:
    """U-NONCE-06: Future timestamp beyond skew raises MessageExpired."""
    manager = NonceManager(max_clock_skew_seconds=300)
    nonce = manager.generate()
    future = _utc_now() + timedelta(seconds=301)

    with pytest.raises(MessageExpired) as exc_info:
        manager.consume(nonce, future)
    assert exc_info.value.nonce == nonce


@pytest.mark.parametrize(
    "bad_nonce",
    [
        "",
        "abc",
        "A" * 64,
        secrets.token_hex(32).upper(),
        secrets.token_hex(31),
        secrets.token_hex(33),
        "g" * 64,
    ],
)
def test_u_nonce_07_malformed_nonce_raises_invalid_nonce_error(
    bad_nonce: str,
) -> None:
    """U-NONCE-07: Malformed nonce raises validation exception."""
    manager = NonceManager()
    with pytest.raises(InvalidNonceError):
        manager.consume(bad_nonce, _utc_now())


def test_u_nonce_08_nonce_recorded_only_after_successful_validation() -> None:
    """U-NONCE-08: consume() records nonce only after successful validation."""
    manager = NonceManager(max_clock_skew_seconds=300)
    valid_nonce = manager.generate()
    expired_nonce = manager.generate()
    malformed_nonce = "not-a-valid-nonce"

    with pytest.raises(MessageExpired):
        manager.consume(expired_nonce, _utc_now() - timedelta(seconds=400))
    with pytest.raises(InvalidNonceError):
        manager.consume(malformed_nonce, _utc_now())

    assert expired_nonce not in manager._used_nonces
    assert malformed_nonce not in manager._used_nonces

    manager.consume(valid_nonce, _utc_now())
    assert valid_nonce in manager._used_nonces


def test_u_nonce_09_thread_safety_multiple_unique_nonces() -> None:
    """U-NONCE-09: Multiple unique nonces consumed successfully under concurrency."""
    manager = NonceManager()
    nonce_count = 32
    nonces = [manager.generate() for _ in range(nonce_count)]
    errors: list[BaseException] = []

    def worker(nonce: str) -> None:
        try:
            manager.consume(nonce, _utc_now())
        except BaseException as exc:  # noqa: BLE001 — collect for assertion
            errors.append(exc)

    threads = [
        threading.Thread(target=worker, args=(nonce,)) for nonce in nonces
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert not errors
    assert len(manager._used_nonces) == nonce_count


def test_u_nonce_10_replay_detection_after_many_consumes() -> None:
    """U-NONCE-10: Replay detection remains correct after many successful consumes."""
    manager = NonceManager()
    consumed: list[str] = []

    for _ in range(100):
        nonce = manager.generate()
        manager.consume(nonce, _utc_now())
        consumed.append(nonce)

    replay_target = consumed[0]
    with pytest.raises(ReplayDetected) as exc_info:
        manager.consume(replay_target, _utc_now())
    assert exc_info.value.nonce == replay_target
