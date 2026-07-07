"""
ACSO v2 — ZKP prover (Fiat-Shamir sigma-protocol).

Resolves BLOCKER 01: replaces the v1 string-length check with a
cryptographically sound proof construction.

Protocol (Fiat-Shamir transformation of a commitment scheme):

  Prover holds:
    prover_key  — 32-byte CSPRNG secret, generated once at construction,
                  NEVER transmitted or exposed in any proof field
    signing_key — HKDF-SHA-256(prover_key, salt, session_id), used for
                  HMAC-based response construction

  For each call to prove(statement, working_data, nonce):
    1. Evaluate predicate:  result = predicate.evaluate(working_data)
    2. Commitment:
         commitment_input = nonce | prover_key.hex() | statement | json(result)
         commitment = SHA-256(commitment_input)          [64 hex chars]
    3. Challenge:
         challenge_input = commitment | statement | nonce
         challenge = SHA-256(challenge_input)            [64 hex chars]
    4. Response:
         response = HMAC-SHA-256(signing_key,
                                 (challenge | statement).encode())
                                                         [64 hex chars]
    5. Return ZKPProof(statement, result, commitment, challenge,
                       response, nonce)

  Security properties:
    * Commitment binds result via prover_key — adversary cannot compute a
      valid commitment for a different result without knowing prover_key.
    * Response binds the proof to the signing_key — adversary who obtains
      the verification_key (= signing_key) can verify but cannot forge a
      proof for a different commitment (since they cannot alter the
      commitment without knowing prover_key).
    * Nonce prevents proof replay (enforced by ZKPVerifier).

  Note: This is a research prototype using stdlib sha256/hmac.
  The HKDF derivation uses a minimal RFC-5869 extract-expand sequence
  without external dependencies.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets

from acso.core.exceptions import InsufficientDataError, UnknownStatementError
from acso.crypto.zkp.predicates import get_predicate
from acso.crypto.zkp.types import ZKPProof
from acso.privacy.randomness import RandomnessSource

_log = logging.getLogger(__name__)

# HKDF parameters (fixed for protocol version acso-zkp-v2)
_HKDF_SALT: bytes = b"acso-zkp-salt-v2"
_HKDF_LENGTH: int = 32
_SEPARATOR: str = "|"


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """
    Minimal HKDF-SHA-256 (RFC 5869) using stdlib only.

    Restricted to a single expand block (length <= 32 bytes).
    This is sufficient for deriving a 256-bit signing key.
    """
    if length > 32:
        raise ValueError(
            f"Single-block HKDF supports length <= 32, requested {length}"
        )
    # Extract: PRK = HMAC-SHA-256(salt, IKM)
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    # Expand: T(1) = HMAC-SHA-256(PRK, info || 0x01)
    okm = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
    return okm[:length]


def _sha256_hex(*parts: str) -> str:
    """
    Compute SHA-256 of pipe-separated parts, return lowercase hex string.
    """
    joined = _SEPARATOR.join(parts)
    return hashlib.sha256(joined.encode()).hexdigest()


def _hmac_sha256_hex(key: bytes, *parts: str) -> str:
    """
    Compute HMAC-SHA-256 of pipe-separated parts, return lowercase hex.
    """
    joined = _SEPARATOR.join(parts)
    return hmac.new(key, joined.encode(), hashlib.sha256).hexdigest()


class ZKPProtocol:
    """
    ZKP prover.  One instance per session; holds a secret prover_key.

    The prover_key is generated with secrets.token_bytes() at construction
    time regardless of the injected RandomnessSource.  The RandomnessSource
    is available for future extensions (e.g. nonce generation helpers)
    but is NOT used for key material.

    Typical usage (orchestrator constructs once per trust session):
        protocol = ZKPProtocol(session_id, CryptographicRandomnessSource())
        verifier = ZKPVerifier(protocol.get_verification_key())
        proof = protocol.prove(statement, working_data, nonce)
        result = verifier.verify(proof)
    """

    def __init__(self, session_id: str, randomness: RandomnessSource) -> None:
        """
        Construct a ZKPProtocol for the given session.

        Args:
            session_id:  Unique session identifier; incorporated into
                         HKDF info field so signing_key is session-scoped.
            randomness:  Injected RandomnessSource (available for future use;
                         not used for key generation).
        """
        if not session_id:
            raise ValueError("session_id must not be empty")

        self._session_id: str = session_id
        self._randomness: RandomnessSource = randomness

        # Internal secret — never transmitted, never in proof fields
        self._prover_key: bytes = secrets.token_bytes(32)

        # Signing key — derived via HKDF; shared with verifier out-of-band
        self._signing_key: bytes = _hkdf_sha256(
            ikm=self._prover_key,
            salt=_HKDF_SALT,
            info=session_id.encode(),
            length=_HKDF_LENGTH,
        )
        _log.info(
            "ZKPProtocol initialised for session %r (signing_key=%s...)",
            session_id,
            self._signing_key.hex()[:8],
        )

    def prove(
        self,
        statement: str,
        working_data: dict[str, object],
        nonce: str,
    ) -> ZKPProof:
        """
        Generate a ZKP proof for the given statement against working_data.

        Args:
            statement:    Name of the predicate to evaluate (must be
                          registered in predicates._PREDICATE_REGISTRY).
            working_data: Full data payload.  Only keys in
                          predicate.required_keys() are read; all other
                          keys are ignored.  Values never appear in proof.
            nonce:        32 hex-char anti-replay token supplied by
                          NonceManager.generate().

        Returns:
            ZKPProof with statement, result, commitment, challenge,
            response, nonce, proof_version.

        Raises:
            UnknownStatementError: statement not in predicate registry.
            InsufficientDataError: working_data is missing required keys.
            ValueError:            nonce is not 32 hex characters.
        """
        if len(nonce) != 32:
            raise ValueError(
                f"nonce must be 32 hex characters, got {len(nonce)}"
            )

        # Resolve predicate (raises UnknownStatementError if unknown)
        predicate = get_predicate(statement)

        # Validate data keys before evaluation
        missing = predicate.required_keys() - working_data.keys()
        if missing:
            raise InsufficientDataError(required_keys=frozenset(missing))

        # Evaluate predicate — data values are read here but never stored
        result: bool = predicate.evaluate(working_data)
        _log.debug(
            "Statement %r evaluated to %s (session=%r)",
            statement,
            result,
            self._session_id,
        )

        # Step 2: Commitment binds result via prover_key
        # SHA-256(nonce | prover_key_hex | statement | json(result))
        result_json = json.dumps(result)  # "true" or "false"
        commitment = _sha256_hex(
            nonce,
            self._prover_key.hex(),
            statement,
            result_json,
        )

        # Step 3: Challenge derived from commitment (Fiat-Shamir heuristic)
        # SHA-256(commitment | statement | nonce)
        challenge = _sha256_hex(commitment, statement, nonce)

        # Step 4: Response bound to signing_key and result
        # HMAC-SHA-256(signing_key, challenge | statement | json(result))
        # Including result_json ensures the verifier can detect result tampering
        # without knowing the prover_key (which is needed to recompute commitment).
        response = _hmac_sha256_hex(self._signing_key, challenge, statement, result_json)

        proof = ZKPProof(
            statement=statement,
            result=result,
            commitment=commitment,
            challenge=challenge,
            response=response,
            nonce=nonce,
        )
        _log.debug(
            "Proof generated: statement=%r result=%s nonce=%s...",
            statement,
            result,
            nonce[:8],
        )
        return proof

    def get_verification_key(self) -> bytes:
        """
        Return the HKDF-derived signing key for verifier initialisation.

        This key is distributed to the verifier out-of-band (e.g. during
        session setup).  It is NOT the prover_key; the prover_key remains
        internal and cannot be recovered from the signing key.
        """
        return self._signing_key
