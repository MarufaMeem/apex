"""
Adversarial tests — ZKP proof forgery attempts.

Test IDs:
  A-FOR-01  Forge response using only public information (no signing_key)
  A-FOR-02  Flip proof.result=True→False then present as if valid
  A-FOR-03  Copy valid proof for statement A, submit as statement B
  A-FOR-04  Submit proof with random 64-hex response field
  A-FOR-05  Attempt to build commitment without prover_key

These tests confirm that the sigma-protocol construction prevents all
forgery attempts that do not require the prover_key or signing_key.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import secrets
import string

import pytest

from acso.core.exceptions import ReplayDetected
from acso.crypto.zkp.protocol import ZKPProtocol, _sha256_hex, _hmac_sha256_hex
from acso.crypto.zkp.types import ZKPProof
from acso.crypto.zkp.verifier import ZKPVerifier
from acso.privacy.randomness import CryptographicRandomnessSource
from tests.conftest import MINIMAL_PATIENT_RECORD, FULL_PATIENT_RECORD


def _make_pair(session_id: str = "adv-session") -> tuple[ZKPProtocol, ZKPVerifier]:
    randomness = CryptographicRandomnessSource()
    protocol = ZKPProtocol(session_id=session_id, randomness=randomness)
    verifier = ZKPVerifier(protocol.get_verification_key())
    return protocol, verifier


def _prove(
    protocol: ZKPProtocol,
    statement: str = "insurance_active",
    data: dict | None = None,
) -> ZKPProof:
    if data is None:
        data = MINIMAL_PATIENT_RECORD
    return protocol.prove(statement, data, secrets.token_hex(16))


# ------------------------------------------------------------------ #
#  A-FOR-01  Forge response using only public values                   #
# ------------------------------------------------------------------ #


def test_a_for_01_forge_response_with_public_nonce_as_key() -> None:
    """
    Adversary has: commitment, challenge, statement, nonce (all from proof).
    Adversary does NOT have: signing_key.
    Attempt: use nonce as the HMAC key instead of signing_key.
    Expected: response_mismatch.
    """
    protocol, verifier = _make_pair()
    proof = _prove(protocol)

    # Forge response using nonce as HMAC key (no signing_key knowledge)
    forged_response = hmac.new(
        proof.nonce.encode(),
        (proof.challenge + "|" + proof.statement).encode(),
        hashlib.sha256,
    ).hexdigest()

    tampered = dataclasses.replace(proof, response=forged_response)
    result = verifier.verify(tampered)
    assert result.valid is False
    assert result.reason == "response_mismatch"


# ------------------------------------------------------------------ #
#  A-FOR-02  Flip result then recompute challenge                      #
# ------------------------------------------------------------------ #


def test_a_for_02_flip_result_recompute_challenge_fails() -> None:
    """
    Adversary flips result (False→True) and tries to forge a matching
    commitment+challenge+response.  Cannot forge commitment without
    prover_key, so challenge reconstruction will diverge.
    """
    protocol, verifier = _make_pair()
    original = _prove(protocol, "insurance_active",
                      {**MINIMAL_PATIENT_RECORD, "insurance_active": False})
    assert original.result is False

    # Adversary knows: statement, nonce (from proof)
    # Adversary does NOT know: prover_key
    # Attempt: build a new commitment for result=True using a random fake key
    fake_key = secrets.token_bytes(32)
    false_commitment = _sha256_hex(
        original.nonce,
        fake_key.hex(),          # Wrong key — adversary guessing
        original.statement,
        "true",                  # Desired result
    )
    false_challenge = _sha256_hex(
        false_commitment, original.statement, original.nonce
    )
    # Even if they could compute a valid HMAC for this challenge, the
    # commitment itself won't match what the verifier reconstructs from
    # the real challenge derivation formula.
    # Build a forged proof with all fields consistent (but wrong key):
    false_response = _hmac_sha256_hex(
        fake_key,   # Not the signing_key
        false_challenge, original.statement
    )

    forged = ZKPProof(
        statement=original.statement,
        result=True,
        commitment=false_commitment,
        challenge=false_challenge,
        response=false_response,
        nonce=original.nonce,
    )

    # Verifier recomputes challenge from proof.commitment → challenge_mismatch
    # because false_commitment encodes a different prover_key than the real one
    # AND response_mismatch because wrong signing_key
    result = verifier.verify(forged)
    assert result.valid is False


# ------------------------------------------------------------------ #
#  A-FOR-03  Copy proof for statement A, present as statement B        #
# ------------------------------------------------------------------ #


def test_a_for_03_statement_substitution_fails() -> None:
    """
    Adversary copies a valid proof for "insurance_active" and changes
    proof.statement to "eligible_for_claim".
    Challenge reconstruction will produce a different result because
    statement is in the challenge hash input.
    """
    protocol, verifier = _make_pair()
    proof = _prove(protocol, "insurance_active")

    tampered = dataclasses.replace(proof, statement="eligible_for_claim")
    result = verifier.verify(tampered)
    assert result.valid is False
    # Changing statement changes reconstructed challenge → mismatch
    assert result.reason in ("challenge_mismatch", "response_mismatch")


# ------------------------------------------------------------------ #
#  A-FOR-04  Random bytes as response                                  #
# ------------------------------------------------------------------ #


def test_a_for_04_random_response_fails() -> None:
    """
    An adversary submits a structurally valid proof with a random
    64-hex response string.  The HMAC comparison must reject it.
    """
    protocol, verifier = _make_pair()
    proof = _prove(protocol)

    random_response = secrets.token_hex(32)  # 64 hex chars
    tampered = dataclasses.replace(proof, response=random_response)
    result = verifier.verify(tampered)
    assert result.valid is False
    assert result.reason == "response_mismatch"


# ------------------------------------------------------------------ #
#  A-FOR-05  Commitment forgery without prover_key                     #
# ------------------------------------------------------------------ #


def test_a_for_05_commitment_forgery_without_prover_key() -> None:
    """
    An adversary tries to build a fresh proof for result=True using a
    guessed or random prover_key.  The resulting commitment encodes a
    different key from the real prover_key, so the verifier's challenge
    reconstruction will succeed (challenge comes from commitment), but
    the response will mismatch because the response HMAC uses the real
    signing_key (derived from the real prover_key).
    """
    protocol, verifier = _make_pair()
    # We obtain a valid nonce by getting a real proof first, then we
    # build a completely different proof with a fake prover_key.
    # (We use a fresh nonce to avoid triggering replay detection.)
    fresh_nonce = secrets.token_hex(16)

    fake_prover_key = secrets.token_bytes(32)
    # Derive a fake signing key from the fake prover_key using the same HKDF
    # (adversary might know the HKDF parameters but not the real prover_key)
    from acso.crypto.zkp.protocol import _hkdf_sha256, _HKDF_SALT, _HKDF_LENGTH
    fake_signing_key = _hkdf_sha256(
        fake_prover_key, _HKDF_SALT, b"adv-session", _HKDF_LENGTH
    )

    # Build internally-consistent forged proof (all fields agree with each other)
    forged_commitment = _sha256_hex(
        fresh_nonce, fake_prover_key.hex(), "insurance_active", "true"
    )
    forged_challenge = _sha256_hex(
        forged_commitment, "insurance_active", fresh_nonce
    )
    forged_response = _hmac_sha256_hex(
        fake_signing_key, forged_challenge, "insurance_active"
    )

    forged = ZKPProof(
        statement="insurance_active",
        result=True,
        commitment=forged_commitment,
        challenge=forged_challenge,
        response=forged_response,
        nonce=fresh_nonce,
    )

    # The verifier reconstructs challenge from commitment (succeeds, as the
    # forged proof is internally consistent) but the response was computed
    # with fake_signing_key, not the real signing_key → response_mismatch.
    result = verifier.verify(forged)
    assert result.valid is False
    assert result.reason == "response_mismatch"


# ------------------------------------------------------------------ #
#  Replay: same valid proof submitted twice                            #
# ------------------------------------------------------------------ #


def test_replay_of_valid_proof_raises() -> None:
    """
    A valid proof submitted twice must raise ReplayDetected on the
    second submission, not return valid=True.
    """
    protocol, verifier = _make_pair()
    proof = _prove(protocol)

    first_result = verifier.verify(proof)
    assert first_result.valid is True

    with pytest.raises(ReplayDetected):
        verifier.verify(proof)
