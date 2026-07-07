"""
ACSO v2 — Message Integrity Layer (BLOCKER 09 resolution).

Provides HMAC-SHA-256 authentication over ``ACSOMessage`` content in transit.
An adversary who modifies any authenticated field — including ``security_mode``
for downgrade attacks — is detected at verification time.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac as _hmac

from acso.core.exceptions import IntegrityCheckFailed
from acso.message.format import ACSOMessage


class MessageIntegrityLayer:
    """
    HMAC-SHA-256 seal/verify layer for ``ACSOMessage``.

    All authenticated bytes are sourced from ``ACSOMessage.canonical_payload_bytes()``.
    The ``hmac_tag`` field is never included in the HMAC input.
    """

    @staticmethod
    def seal(message: ACSOMessage, shared_secret: bytes) -> ACSOMessage:
        """
        Compute HMAC-SHA-256 and return a new message with ``hmac_tag`` set.

        The original frozen instance is never mutated.
        """
        tag = _hmac.new(
            shared_secret,
            message.canonical_payload_bytes(),
            hashlib.sha256,
        ).hexdigest()
        return dataclasses.replace(message, hmac_tag=tag)

    @staticmethod
    def verify(message: ACSOMessage, shared_secret: bytes) -> None:
        """
        Recompute the HMAC and compare with ``message.hmac_tag``.

        Raises ``IntegrityCheckFailed`` on any mismatch or missing tag.
        """
        if not message.hmac_tag:
            raise IntegrityCheckFailed("hmac_tag is absent — message was not sealed")

        expected = _hmac.new(
            shared_secret,
            message.canonical_payload_bytes(),
            hashlib.sha256,
        ).hexdigest()

        if not _hmac.compare_digest(message.hmac_tag, expected):
            raise IntegrityCheckFailed(
                f"HMAC mismatch for transaction_id={message.transaction_id!r}"
            )
