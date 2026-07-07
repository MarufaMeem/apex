"""
ACSO v2 — ZKP verifier.

Resolves BLOCKER 01 (verifier side): replaces v1's string-length checks
with a nine-step cryptographic verification algorithm.

The verifier holds the signing_key (= verification_key) obtained from
ZKPProtocol.get_verification_key() out-of-band during session setup.

Nine-step verification algorithm:
  1. Validate proof field lengths (64/64/64 hex for commitment/challenge/
     response; 32 hex for nonce).
  2. Check proof.nonce not in _used_proof_nonces (replay prevention).
  3. Reconstruct expected_challenge:
       SHA-256(proof.commitment | proof.statement | proof.nonce)
  4. Assert proof.challenge == expected_challenge.
     Early exit with reason="challenge_mismatch" on failure.
  5. Compute expected_response:
       HMAC-SHA-256(verification_key, proof.challenge | proof.statement)
  6. Constant-time comparison:
       hmac.compare_digest(proof.response, expected_response)
  7. Return ZKPVerificationResult(valid=False, reason="response_mismatch")
     on mismatch.
  8. Record proof.nonce in _used_proof_nonces.
  9. Return ZKPVerificationResult(valid=True).

Security notes:
  - Step 4 (challenge_mismatch) is not constant-time, but since the
    challenge is derived from public fields already in the proof, leaking
    whether it matches reveals nothing about the secret key.
  - Step 6 uses hmac.compare_digest, which is constant-time in Python
    (avoids timing oracle on the HMAC comparison).
  - ReplayDetected is raised (not returned) at step 2 so the pipeline
    can record it as a security event with different handling than a
    failed proof.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging

from acso.core.exceptions import ReplayDetected
from acso.crypto.zkp.types import ZKPProof, ZKPVerificationResult

_log = logging.getLogger(__name__)

_SEPARATOR: str = "|"


def _sha256_hex(*parts: str) -> str:
    joined = _SEPARATOR.join(parts)
    return hashlib.sha256(joined.encode()).hexdigest()


def _hmac_sha256_hex(key: bytes, *parts: str) -> str:
    joined = _SEPARATOR.join(parts)
    return hmac.new(key, joined.encode(), hashlib.sha256).hexdigest()


class ZKPVerifier:
    """
    ZKP verifier.  One instance per session; holds the signing_key.

    Maintains a set of consumed nonces to prevent proof replay within
    the session lifetime.  For multi-session deployments the nonce set
    should be persisted; this prototype uses in-memory storage.

    Typical usage:
        verifier = ZKPVerifier(protocol.get_verification_key())
        result = verifier.verify(proof)
        if not result.valid:
            handle_failure(result.reason)
    """

    def __init__(self, verification_key: bytes) -> None:
        """
        Args:
            verification_key: The signing key obtained from
                              ZKPProtocol.get_verification_key().
                              Must be exactly 32 bytes.
        """
        if not verification_key:
            raise ValueError("verification_key must not be empty")
        if len(verification_key) != 32:
            raise ValueError(
                f"verification_key must be 32 bytes, got {len(verification_key)}"
            )
        self._verification_key: bytes = verification_key
        self._used_proof_nonces: set[str] = set()

    def verify(self, proof: ZKPProof) -> ZKPVerificationResult:
        """
        Verify a ZKPProof.  Returns ZKPVerificationResult in all cases
        except nonce reuse, which raises ReplayDetected.

        Args:
            proof: The ZKPProof to verify.

        Returns:
            ZKPVerificationResult(valid=True)  — proof is sound.
            ZKPVerificationResult(valid=False, reason=...)
              reason values:
                "invalid_field_lengths"  — a field has wrong length
                "challenge_mismatch"     — challenge reconstruction failed
                "response_mismatch"      — HMAC comparison failed

        Raises:
            ReplayDetected: proof.nonce was already consumed.
        """
        # Step 1: Validate field lengths
        field_errors: list[str] = []
        if len(proof.commitment) != 64:
            field_errors.append(
                f"commitment length={len(proof.commitment)}, expected 64"
            )
        if len(proof.challenge) != 64:
            field_errors.append(
                f"challenge length={len(proof.challenge)}, expected 64"
            )
        if len(proof.response) != 64:
            field_errors.append(
                f"response length={len(proof.response)}, expected 64"
            )
        if len(proof.nonce) != 32:
            field_errors.append(
                f"nonce length={len(proof.nonce)}, expected 32"
            )
        if field_errors:
            _log.warning(
                "ZKP field length validation failed: %s", "; ".join(field_errors)
            )
            return ZKPVerificationResult(
                valid=False,
                statement=proof.statement,
                result=proof.result,
                reason="invalid_field_lengths",
            )

        # Step 2: Replay check — raises, does not return
        if proof.nonce in self._used_proof_nonces:
            _log.warning(
                "ZKP replay detected: nonce=%s statement=%r",
                proof.nonce,
                proof.statement,
            )
            raise ReplayDetected(proof.nonce)

        # Step 3: Reconstruct challenge
        expected_challenge = _sha256_hex(
            proof.commitment, proof.statement, proof.nonce
        )

        # Step 4: Assert challenge matches (not constant-time — see module docstring)
        if proof.challenge != expected_challenge:
            _log.warning(
                "ZKP challenge mismatch: statement=%r nonce=%s...",
                proof.statement,
                proof.nonce[:8],
            )
            return ZKPVerificationResult(
                valid=False,
                statement=proof.statement,
                result=proof.result,
                reason="challenge_mismatch",
            )

        # Step 5: Compute expected response
        # json.dumps(proof.result) must be included to detect result tampering.
        # The prover always covers result in the HMAC input; the verifier must
        # mirror this so that flipping result causes a response_mismatch.
        expected_response = _hmac_sha256_hex(
            self._verification_key,
            proof.challenge,
            proof.statement,
            json.dumps(proof.result),
        )

        # Step 6: Constant-time HMAC comparison
        if not hmac.compare_digest(proof.response, expected_response):
            _log.warning(
                "ZKP response mismatch: statement=%r nonce=%s...",
                proof.statement,
                proof.nonce[:8],
            )
            return ZKPVerificationResult(
                valid=False,
                statement=proof.statement,
                result=proof.result,
                reason="response_mismatch",
            )

        # Step 8: Record nonce (only after all checks pass)
        self._used_proof_nonces.add(proof.nonce)

        _log.info(
            "ZKP verified: statement=%r result=%s nonce=%s...",
            proof.statement,
            proof.result,
            proof.nonce[:8],
        )

        # Step 9: Return success
        return ZKPVerificationResult(
            valid=True,
            statement=proof.statement,
            result=proof.result,
        )

    def nonces_consumed(self) -> int:
        """Return count of nonces consumed by this verifier (for diagnostics)."""
        return len(self._used_proof_nonces)
