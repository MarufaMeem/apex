"""
Unit tests for acso.crypto.zkp.verifier — ZKPVerifier.

Test IDs:
  U-VER-01  valid proof verifies to True
  U-VER-02  tampered commitment causes verification failure
  U-VER-03  tampered response causes verification failure
  U-VER-04  tampered result causes verification failure
  U-VER-05  wrong statement causes verification failure
  U-VER-06  replay detection: second verify() of same nonce raises
  U-VER-07  wrong verification key causes failure
  U-VER-08  nonce is consumed in _used_proof_nonces after success
  U-VER-09  forged response (computed without signing_key) fails
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import secrets

import pytest

from acso.core.exceptions import ReplayDetected
from acso.crypto.zkp.protocol import ZKPProtocol
from acso.crypto.zkp.types import ZKPProof, ZKPVerificationResult
from acso.crypto.zkp.verifier import ZKPVerifier
from acso.privacy.randomness import CryptographicRandomnessSource
from tests.conftest import MINIMAL_PATIENT_RECORD


# ------------------------------------------------------------------ #
#  Helpers                                                             #
# ------------------------------------------------------------------ #


def _tamper(proof: ZKPProof, **overrides: object) -> ZKPProof:
    """Return a new ZKPProof with selected fields replaced."""
    return dataclasses.replace(proof, **overrides)


def _valid_proof_and_verifier(
    statement: str = "insurance_active",
    data: dict | None = None,
) -> tuple[ZKPProof, ZKPVerifier]:
    """Build a valid proof + matching verifier pair."""
    if data is None:
        data = MINIMAL_PATIENT_RECORD
    randomness = CryptographicRandomnessSource()
    protocol = ZKPProtocol(session_id="test-session", randomness=randomness)
    verifier = ZKPVerifier(protocol.get_verification_key())
    nonce = secrets.token_hex(16)
    proof = protocol.prove(statement, data, nonce)
    return proof, verifier


# ------------------------------------------------------------------ #
#  U-VER-01  Valid proof verifies to True                             #
# ------------------------------------------------------------------ #


def test_valid_proof_verifies_true(
    zkp_protocol: ZKPProtocol, zkp_verifier: ZKPVerifier, fresh_nonce: str
) -> None:
    proof = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, fresh_nonce)
    result = zkp_verifier.verify(proof)
    assert result.valid is True
    assert result.statement == "insurance_active"
    assert result.result is True
    assert result.reason is None


# ------------------------------------------------------------------ #
#  U-VER-02  Tampered commitment causes failure                        #
# ------------------------------------------------------------------ #


def test_tampered_commitment_fails(
    zkp_protocol: ZKPProtocol, zkp_verifier: ZKPVerifier, fresh_nonce: str
) -> None:
    proof = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, fresh_nonce)
    # Flip last hex char to corrupt commitment
    bad_commit = proof.commitment[:-1] + ("a" if proof.commitment[-1] != "a" else "b")
    tampered = _tamper(proof, commitment=bad_commit)
    result = zkp_verifier.verify(tampered)
    assert result.valid is False
    assert result.reason == "challenge_mismatch"


# ------------------------------------------------------------------ #
#  U-VER-03  Tampered response causes failure                          #
# ------------------------------------------------------------------ #


def test_tampered_response_fails(
    zkp_protocol: ZKPProtocol, zkp_verifier: ZKPVerifier, fresh_nonce: str
) -> None:
    proof = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, fresh_nonce)
    bad_resp = proof.response[:-1] + ("a" if proof.response[-1] != "a" else "b")
    tampered = _tamper(proof, response=bad_resp)
    result = zkp_verifier.verify(tampered)
    assert result.valid is False
    assert result.reason == "response_mismatch"


# ------------------------------------------------------------------ #
#  U-VER-04  Tampered result causes failure                            #
# ------------------------------------------------------------------ #


def test_tampered_result_fails(
    zkp_protocol: ZKPProtocol, zkp_verifier: ZKPVerifier, fresh_nonce: str
) -> None:
    """
    Flipping proof.result changes the commitment input, causing the
    verifier's reconstructed challenge to diverge from proof.challenge.
    """
    proof = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, fresh_nonce)
    tampered = _tamper(proof, result=not proof.result)
    result = zkp_verifier.verify(tampered)
    assert result.valid is False
    # Flipping result changes commitment → challenge mismatch
    assert result.reason in ("challenge_mismatch", "response_mismatch")


# ------------------------------------------------------------------ #
#  U-VER-05  Wrong statement causes failure                            #
# ------------------------------------------------------------------ #


def test_wrong_statement_fails(
    zkp_protocol: ZKPProtocol, zkp_verifier: ZKPVerifier, fresh_nonce: str
) -> None:
    proof = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, fresh_nonce)
    # Swap statement but keep all other fields — challenge will mismatch
    tampered = _tamper(proof, statement="eligible_for_claim")
    result = zkp_verifier.verify(tampered)
    assert result.valid is False


# ------------------------------------------------------------------ #
#  U-VER-06  Replay detection                                          #
# ------------------------------------------------------------------ #


def test_replay_detection_raises(
    zkp_protocol: ZKPProtocol, zkp_verifier: ZKPVerifier, fresh_nonce: str
) -> None:
    proof = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, fresh_nonce)
    # First verify — succeeds
    result = zkp_verifier.verify(proof)
    assert result.valid is True
    # Second verify — must raise ReplayDetected
    with pytest.raises(ReplayDetected) as exc_info:
        zkp_verifier.verify(proof)
    assert exc_info.value.nonce == proof.nonce


# ------------------------------------------------------------------ #
#  U-VER-07  Wrong verification key causes failure                     #
# ------------------------------------------------------------------ #


def test_wrong_verification_key_fails() -> None:
    proof, _ = _valid_proof_and_verifier()
    # Build a verifier with a DIFFERENT key
    wrong_key = secrets.token_bytes(32)
    bad_verifier = ZKPVerifier(wrong_key)
    result = bad_verifier.verify(proof)
    assert result.valid is False
    assert result.reason == "response_mismatch"


# ------------------------------------------------------------------ #
#  U-VER-08  Nonce consumed after successful verify                    #
# ------------------------------------------------------------------ #


def test_nonce_consumed_after_verify(
    zkp_protocol: ZKPProtocol, zkp_verifier: ZKPVerifier, fresh_nonce: str
) -> None:
    proof = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, fresh_nonce)
    assert zkp_verifier.nonces_consumed() == 0
    zkp_verifier.verify(proof)
    assert zkp_verifier.nonces_consumed() == 1
    assert proof.nonce in zkp_verifier._used_proof_nonces


# ------------------------------------------------------------------ #
#  U-VER-09  Forged response (computed without signing key) fails      #
# ------------------------------------------------------------------ #


def test_forged_response_without_signing_key_fails() -> None:
    """
    An adversary who only knows the nonce (public) attempts to forge
    a response using HMAC(nonce, ...) instead of HMAC(signing_key, ...).
    This must fail at the response_mismatch step.
    """
    proof, verifier = _valid_proof_and_verifier()

    # Forge: compute HMAC with nonce as key (public info only)
    forged_response = hmac.new(
        proof.nonce.encode(),
        (proof.challenge + "|" + proof.statement).encode(),
        hashlib.sha256,
    ).hexdigest()

    tampered = _tamper(proof, response=forged_response)
    result = verifier.verify(tampered)
    assert result.valid is False
    assert result.reason == "response_mismatch"


# ------------------------------------------------------------------ #
#  Additional edge cases                                               #
# ------------------------------------------------------------------ #


def test_invalid_field_length_rejected() -> None:
    """A proof with wrong-length fields is rejected before any HMAC work."""
    randomness = CryptographicRandomnessSource()
    protocol = ZKPProtocol("s1", randomness)
    verifier = ZKPVerifier(protocol.get_verification_key())
    nonce = secrets.token_hex(16)
    proof = protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, nonce)
    # ZKPProof validates field lengths at construction — we bypass by
    # constructing a raw dict and reconstructing
    raw = proof.to_dict()
    raw["commitment"] = "tooshort"
    with pytest.raises(ValueError, match="64 hex chars"):
        ZKPProof.from_dict(raw)


def test_verify_false_result_proof() -> None:
    """
    A proof for result=False (e.g. insurance not active) must still
    verify correctly — soundness applies to both True and False claims.
    """
    randomness = CryptographicRandomnessSource()
    protocol = ZKPProtocol("s2", randomness)
    verifier = ZKPVerifier(protocol.get_verification_key())
    inactive = {**MINIMAL_PATIENT_RECORD, "insurance_active": False}
    nonce = secrets.token_hex(16)
    proof = protocol.prove("insurance_active", inactive, nonce)
    assert proof.result is False
    result = verifier.verify(proof)
    assert result.valid is True
    assert result.result is False


def test_multiple_independent_proofs_verify(
    zkp_protocol: ZKPProtocol, zkp_verifier: ZKPVerifier
) -> None:
    """Multiple distinct proofs on the same verifier all succeed."""
    for i in range(5):
        nonce = secrets.token_hex(16)
        proof = zkp_protocol.prove(
            "insurance_active", MINIMAL_PATIENT_RECORD, nonce
        )
        result = zkp_verifier.verify(proof)
        assert result.valid is True, f"Proof {i} failed"
    assert zkp_verifier.nonces_consumed() == 5
