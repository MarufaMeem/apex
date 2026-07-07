"""
ACSO v2 — Message-level replay protection (BLOCKER 10 resolution).

``NonceManager`` provides transport-layer nonce generation, consumption tracking,
and clock-skew enforcement so authenticated ``ACSOMessage`` instances cannot be
captured and resent later.

Replay protection is **process-scoped**: the consumed-nonce store lives in memory
only and is not shared across processes or restarts.  Multi-instance deployments
require an external nonce store (out of scope for this prototype).
"""

from __future__ import annotations

import re
import secrets
import threading
from datetime import datetime, timezone

from acso.core.exceptions import InvalidNonceError, MessageExpired, ReplayDetected

_NONCE_HEX_LENGTH = 64
_NONCE_PATTERN = re.compile(r"^[0-9a-f]{64}$")


class NonceManager:
    """
    In-memory nonce generator and replay guard for ACSO wire messages.

    Parameters
    ----------
    max_clock_skew_seconds : int
        Maximum permitted absolute clock skew between a message timestamp and
        the verifier's current UTC time.  Defaults to 300 seconds (5 minutes).

    Notes
    -----
    The ``_used_nonces`` store is held only in process memory.  Restarting the
    process clears replay state; callers must document this limitation for
    production deployments.
    """

    def __init__(self, max_clock_skew_seconds: int = 300) -> None:
        if max_clock_skew_seconds <= 0:
            raise ValueError("max_clock_skew_seconds must be positive")
        self._max_clock_skew_seconds = max_clock_skew_seconds
        self._used_nonces: dict[str, datetime] = {}
        self._lock = threading.Lock()

    def generate(self) -> str:
        """
        Return a fresh cryptographically secure message nonce.

        Returns
        -------
        str
            32 random bytes encoded as a 64-character lowercase hex string.
        """
        return secrets.token_hex(32)

    def consume(self, nonce: str, timestamp: datetime) -> None:
        """
        Validate and record a message nonce, rejecting replays and stale messages.

        Validation order
        ----------------
        1. Nonce format (64 lowercase hex digits).
        2. Timestamp within ``±max_clock_skew_seconds`` of current UTC time.
        3. Nonce not previously consumed.

        On success the nonce is recorded in ``_used_nonces`` and ``None`` is
        returned implicitly.

        Parameters
        ----------
        nonce : str
            Message nonce to consume.
        timestamp : datetime
            Message timestamp associated with the nonce.  Naive datetimes are
            treated as UTC.

        Raises
        ------
        InvalidNonceError
            If ``nonce`` is empty or not exactly 64 lowercase hex characters.
        MessageExpired
            If ``timestamp`` is older than or further in the future than the
            permitted skew window.
        ReplayDetected
            If ``nonce`` was already consumed by this manager instance.
        """
        self._validate_nonce_format(nonce)
        self._validate_timestamp(nonce, timestamp)

        with self._lock:
            if nonce in self._used_nonces:
                raise ReplayDetected(nonce)
            self._used_nonces[nonce] = timestamp

    @staticmethod
    def _validate_nonce_format(nonce: str) -> None:
        if not nonce:
            raise InvalidNonceError(nonce, "nonce must not be empty")
        if len(nonce) != _NONCE_HEX_LENGTH:
            raise InvalidNonceError(
                nonce,
                f"expected {_NONCE_HEX_LENGTH} hex characters, got {len(nonce)}",
            )
        if nonce != nonce.lower():
            raise InvalidNonceError(nonce, "nonce must use lowercase hexadecimal")
        if _NONCE_PATTERN.fullmatch(nonce) is None:
            raise InvalidNonceError(nonce, "nonce must contain only hex digits")

    def _validate_timestamp(self, nonce: str, timestamp: datetime) -> None:
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        now = datetime.now(timezone.utc)
        delta_seconds = (now - timestamp).total_seconds()

        if delta_seconds > self._max_clock_skew_seconds:
            raise MessageExpired(nonce, timestamp.isoformat())
        if delta_seconds < -self._max_clock_skew_seconds:
            raise MessageExpired(nonce, timestamp.isoformat())
