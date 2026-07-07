"""
ACSO v2 — ZKP proof and verification result types.

Frozen dataclasses only; no logic.  Imported by protocol.py,
verifier.py, and all test modules.  Kept in a separate file to
prevent circular imports between the prover and verifier.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass(frozen=True)
class ZKPProof:
    """
    A Fiat-Shamir sigma-protocol proof produced by ZKPProtocol.prove().

    All hex fields use lowercase hexadecimal (Python hashlib default).
    Field lengths are verified by ZKPVerifier before any further checks.

    commitment  — 64 hex chars (SHA-256 of nonce|prover_key_hex|statement|result)
    challenge   — 64 hex chars (SHA-256 of commitment|statement|nonce)
    response    — 64 hex chars (HMAC-SHA-256 of signing_key over challenge|statement)
    nonce       — 32 hex chars (supplied by caller; unique per proof)
    proof_version — "acso-zkp-v2" (fixed; allows future format negotiation)
    """

    statement: str
    result: bool
    commitment: str
    challenge: str
    response: str
    nonce: str
    proof_version: str = field(default="acso-zkp-v2")

    def __post_init__(self) -> None:
        if len(self.commitment) != 64:
            raise ValueError(
                f"ZKPProof.commitment must be 64 hex chars, got {len(self.commitment)}"
            )
        if len(self.challenge) != 64:
            raise ValueError(
                f"ZKPProof.challenge must be 64 hex chars, got {len(self.challenge)}"
            )
        if len(self.response) != 64:
            raise ValueError(
                f"ZKPProof.response must be 64 hex chars, got {len(self.response)}"
            )
        if len(self.nonce) != 32:
            raise ValueError(
                f"ZKPProof.nonce must be 32 hex chars, got {len(self.nonce)}"
            )

    def to_dict(self) -> dict[str, object]:
        """Serialise to a plain dict for inclusion in ACSOMessage.proof."""
        return {
            "statement": self.statement,
            "result": self.result,
            "commitment": self.commitment,
            "challenge": self.challenge,
            "response": self.response,
            "nonce": self.nonce,
            "proof_version": self.proof_version,
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> "ZKPProof":
        """Deserialise from a plain dict (e.g. after JSON decoding)."""
        return cls(
            statement=str(data["statement"]),
            result=bool(data["result"]),
            commitment=str(data["commitment"]),
            challenge=str(data["challenge"]),
            response=str(data["response"]),
            nonce=str(data["nonce"]),
            proof_version=str(data.get("proof_version", "acso-zkp-v2")),
        )


@dataclass(frozen=True)
class ZKPVerificationResult:
    """
    Outcome of ZKPVerifier.verify().

    valid=False does not raise; callers inspect this struct.
    ReplayDetected IS raised (not returned) when a nonce is reused.
    """

    valid: bool
    statement: str
    result: bool
    reason: Optional[str] = field(default=None)
