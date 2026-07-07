"""
ACSO v2 — Wire format definitions.

Defines the two primary data structures:
  * AgentRequest  — submitted to the orchestrator by a sending agent
  * ACSOMessage   — the authenticated, secured wire message

Critical changes from v1:
  - AgentRequest.sensitivity_hint REMOVED (agent cannot influence risk score)
  - AgentRequest.zkp_statements   REMOVED (statements come from ZKPTaskStatementMapper)
  - ACSOMessage adds: hmac_tag, transaction_id, nonce, protocol_version
  - SecurityMode enum covers all five strategy outcomes including BLOCKED
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


# ------------------------------------------------------------------ #
#  Enums                                                               #
# ------------------------------------------------------------------ #


class SecurityMode(str, Enum):
    """All possible strategy outcomes, including the blocked state."""

    ZKP = "ZKP"
    SD = "SD"
    DP = "DP"
    PLAIN = "PLAIN"
    BLOCKED = "BLOCKED"


class ProtocolVersion(str, Enum):
    """Supported protocol versions.  Receivers reject mismatches."""

    V2 = "acso-v2"


# ------------------------------------------------------------------ #
#  AgentRequest                                                        #
# ------------------------------------------------------------------ #


@dataclass(frozen=True)
class AgentRequest:
    """
    Request submitted by a sending agent to SecurityOrchestrator.process().

    Fields intentionally absent (removed from v1):
      sensitivity_hint — agents cannot influence risk score
      zkp_statements   — statements are always sourced from ZKPTaskStatementMapper
    """

    requester: str
    target: str
    task: str
    domain: str
    context: dict[str, Any] = field(default_factory=dict, hash=False, compare=True)

    def __post_init__(self) -> None:
        if not self.requester:
            raise ValueError("AgentRequest.requester must not be empty")
        if not self.target:
            raise ValueError("AgentRequest.target must not be empty")
        if not self.task:
            raise ValueError("AgentRequest.task must not be empty")
        if not self.domain:
            raise ValueError("AgentRequest.domain must not be empty")


# ------------------------------------------------------------------ #
#  ACSOMessage                                                         #
# ------------------------------------------------------------------ #


@dataclass(frozen=True)
class ACSOMessage:
    """
    Authenticated, secured inter-agent message (protocol version acso-v2).

    Field ordering in this dataclass matches the canonical byte ordering
    used by ``canonical_payload_bytes()`` — do not reorder.

    Fields covered by HMAC (fields 1–11, in order):
        transaction_id, nonce, timestamp_iso, protocol_version,
        requester_id, target_id, task, domain, security_mode,
        secured_payload, proof

    Fields explicitly excluded from HMAC:
        audit_metadata — may be annotated after sealing
        hmac_tag       — must be absent during computation, present after
    """

    # --- Authenticated content fields (covered by HMAC) ---
    transaction_id: str
    nonce: str
    timestamp_iso: str
    protocol_version: str
    requester_id: str
    target_id: str
    task: str
    domain: str
    security_mode: SecurityMode
    secured_payload: dict[str, Any] = field(default_factory=dict, hash=False)
    proof: dict[str, Any] = field(default_factory=dict, hash=False)

    # --- Non-authenticated fields ---
    audit_metadata: dict[str, Any] = field(default_factory=dict, hash=False)
    hmac_tag: str = ""

    def __post_init__(self) -> None:
        if not self.transaction_id:
            raise ValueError("ACSOMessage.transaction_id must not be empty")
        if not self.nonce:
            raise ValueError("ACSOMessage.nonce must not be empty")
        if not self.timestamp_iso:
            raise ValueError("ACSOMessage.timestamp_iso must not be empty")
        if self.protocol_version not in (v.value for v in ProtocolVersion):
            raise ValueError(
                f"Unsupported protocol_version: {self.protocol_version!r}. "
                f"Expected one of {[v.value for v in ProtocolVersion]}"
            )

    @property
    def message_id(self) -> str:
        """
        Stable identifier derived from content fields.
        Consistent across serialisation roundtrips.
        """
        content = f"{self.transaction_id}:{self.nonce}:{self.timestamp_iso}"
        return hashlib.sha256(content.encode()).hexdigest()[:32]

    def canonical_payload_bytes(self) -> bytes:
        """
        Canonical byte sequence for HMAC authentication (fields 1–11).

        Covers transaction_id, nonce, timestamp_iso, protocol_version,
        requester_id, target_id, task, domain, security_mode,
        secured_payload, and proof.  ``hmac_tag`` and ``audit_metadata`` are
        excluded.  Used exclusively by ``MessageIntegrityLayer``.
        """
        parts: list[bytes] = [
            self.transaction_id.encode(),
            self.nonce.encode(),
            self.timestamp_iso.encode(),
            self.protocol_version.encode(),
            self.requester_id.encode(),
            self.target_id.encode(),
            self.task.encode(),
            self.domain.encode(),
            self.security_mode.value.encode(),
            json.dumps(
                self.secured_payload, sort_keys=True, separators=(",", ":")
            ).encode(),
            json.dumps(self.proof, sort_keys=True, separators=(",", ":")).encode(),
        ]
        return b"|".join(parts)
