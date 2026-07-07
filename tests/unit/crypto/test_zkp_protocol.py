"""
Unit tests for acso.crypto.zkp.protocol — ZKPProtocol (prover).

Test IDs:
  U-ZKP-01  commitment is deterministic for same (statement, data, nonce)
  U-ZKP-02  commitment changes when nonce changes
  U-ZKP-03  challenge is reproducible from commitment + statement + nonce
  U-ZKP-04  response is exactly 64 hex characters
  U-ZKP-05  prover_key never appears directly in any proof field
  U-ZKP-06  proof_version is "acso-zkp-v2"
  U-ZKP-07  different statements produce different proofs
  U-ZKP-08  result=False produces a structurally valid proof
  U-ZKP-09  InsufficientDataError raised when required keys missing
  U-ZKP-10  UnknownStatementError raised for unregistered statement
  U-ZKP-11  prove() rejects nonce that is not 32 hex chars
"""

from __future__ import annotations

import hashlib
import secrets

import pytest

from acso.core.exceptions import InsufficientDataError, UnknownStatementError
from acso.crypto.zkp.protocol import ZKPProtocol, _sha256_hex
from acso.crypto.zkp.types import ZKPProof
from acso.privacy.randomness import CryptographicRandomnessSource
from tests.conftest import FULL_PATIENT_RECORD, MINIMAL_PATIENT_RECORD


# ------------------------------------------------------------------ #
#  U-ZKP-01  Commitment is deterministic for same inputs              #
# ------------------------------------------------------------------ #


def test_commitment_is_deterministic_for_same_inputs(
    zkp_protocol: ZKPProtocol, fresh_nonce: str
) -> None:
    """Same protocol instance + same inputs → identical commitment."""
    proof_a = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, fresh_nonce)
    proof_b = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, fresh_nonce)
    assert proof_a.commitment == proof_b.commitment


# ------------------------------------------------------------------ #
#  U-ZKP-02  Commitment changes with different nonce                   #
# ------------------------------------------------------------------ #


def test_commitment_changes_with_different_nonce(zkp_protocol: ZKPProtocol) -> None:
    """Different nonces on the same protocol instance → different commitments."""
    nonce_a = secrets.token_hex(16)
    nonce_b = secrets.token_hex(16)
    # Regenerate if collision (astronomically unlikely but guard anyway)
    while nonce_b == nonce_a:
        nonce_b = secrets.token_hex(16)

    proof_a = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, nonce_a)
    proof_b = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, nonce_b)
    assert proof_a.commitment != proof_b.commitment


# ------------------------------------------------------------------ #
#  U-ZKP-03  Challenge is reproducible from commitment + statement + nonce #
# ------------------------------------------------------------------ #


def test_challenge_derivation_is_reproducible(
    zkp_protocol: ZKPProtocol, fresh_nonce: str
) -> None:
    """
    challenge must equal SHA-256(commitment | statement | nonce).
    The verifier uses the same formula; if it differs, verification fails.
    """
    proof = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, fresh_nonce)

    expected_challenge = _sha256_hex(
        proof.commitment, proof.statement, proof.nonce
    )
    assert proof.challenge == expected_challenge


# ------------------------------------------------------------------ #
#  U-ZKP-04  Response is exactly 64 hex characters                    #
# ------------------------------------------------------------------ #


def test_response_is_64_hex_characters(
    zkp_protocol: ZKPProtocol, fresh_nonce: str
) -> None:
    proof = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, fresh_nonce)
    assert len(proof.response) == 64
    assert all(c in "0123456789abcdef" for c in proof.response)


# ------------------------------------------------------------------ #
#  U-ZKP-05  prover_key never appears directly in proof fields         #
# ------------------------------------------------------------------ #


def test_prover_key_never_in_proof_fields(
    zkp_protocol: ZKPProtocol, fresh_nonce: str
) -> None:
    """
    _prover_key is internal; its hex representation must not appear
    as a literal value in any proof field.  (It IS included inside the
    commitment hash input, but the commitment is a hash — not the key.)
    """
    proof = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, fresh_nonce)
    prover_key_hex = zkp_protocol._prover_key.hex()

    assert proof.commitment != prover_key_hex
    assert proof.challenge != prover_key_hex
    assert proof.response != prover_key_hex
    assert proof.nonce != prover_key_hex
    assert proof.statement != prover_key_hex


# ------------------------------------------------------------------ #
#  U-ZKP-06  proof_version is "acso-zkp-v2"                           #
# ------------------------------------------------------------------ #


def test_proof_version_is_acso_zkp_v2(
    zkp_protocol: ZKPProtocol, fresh_nonce: str
) -> None:
    proof = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, fresh_nonce)
    assert proof.proof_version == "acso-zkp-v2"


# ------------------------------------------------------------------ #
#  U-ZKP-07  Different statements produce different proofs             #
# ------------------------------------------------------------------ #


def test_different_statements_produce_different_proofs(
    zkp_protocol: ZKPProtocol,
) -> None:
    """Two different statements must produce distinct commitments/challenges/responses."""
    nonce_a = secrets.token_hex(16)
    nonce_b = secrets.token_hex(16)
    while nonce_b == nonce_a:
        nonce_b = secrets.token_hex(16)

    proof_a = zkp_protocol.prove(
        "insurance_active", FULL_PATIENT_RECORD, nonce_a
    )
    proof_b = zkp_protocol.prove(
        "eligible_for_claim", FULL_PATIENT_RECORD, nonce_b
    )

    # Commitments must differ (different statement in hash input)
    assert proof_a.commitment != proof_b.commitment
    # Responses must differ (different challenge + statement in HMAC input)
    assert proof_a.response != proof_b.response


# ------------------------------------------------------------------ #
#  U-ZKP-08  result=False produces a structurally valid proof          #
# ------------------------------------------------------------------ #


def test_false_result_produces_valid_proof_structure(
    zkp_protocol: ZKPProtocol,
) -> None:
    """Proving a false claim must still produce a well-formed ZKPProof."""
    # inactive insurance → EligibilityCheck evaluates to False
    inactive_data = {**MINIMAL_PATIENT_RECORD, "insurance_active": False}
    nonce = secrets.token_hex(16)
    proof = zkp_protocol.prove("insurance_active", inactive_data, nonce)

    assert proof.result is False
    assert len(proof.commitment) == 64
    assert len(proof.challenge) == 64
    assert len(proof.response) == 64
    assert len(proof.nonce) == 32
    assert proof.proof_version == "acso-zkp-v2"


# ------------------------------------------------------------------ #
#  U-ZKP-09  InsufficientDataError raised when required keys missing   #
# ------------------------------------------------------------------ #


def test_insufficient_data_raises_error(
    zkp_protocol: ZKPProtocol, fresh_nonce: str
) -> None:
    # "eligible_for_claim" requires insurance_active and age
    incomplete = {"disease_category": "respiratory"}
    with pytest.raises(InsufficientDataError) as exc_info:
        zkp_protocol.prove("eligible_for_claim", incomplete, fresh_nonce)

    missing = exc_info.value.required_keys
    assert "insurance_active" in missing or "age" in missing


# ------------------------------------------------------------------ #
#  U-ZKP-10  UnknownStatementError raised for unregistered statement   #
# ------------------------------------------------------------------ #


def test_unknown_statement_raises_error(
    zkp_protocol: ZKPProtocol, fresh_nonce: str
) -> None:
    with pytest.raises(UnknownStatementError) as exc_info:
        zkp_protocol.prove("nonexistent_statement", FULL_PATIENT_RECORD, fresh_nonce)
    assert exc_info.value.statement == "nonexistent_statement"


# ------------------------------------------------------------------ #
#  U-ZKP-11  prove() rejects nonce that is not 32 hex chars            #
# ------------------------------------------------------------------ #


def test_short_nonce_raises_value_error(
    zkp_protocol: ZKPProtocol,
) -> None:
    with pytest.raises(ValueError, match="nonce must be 32 hex characters"):
        zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, "tooshort")


def test_empty_nonce_raises_value_error(
    zkp_protocol: ZKPProtocol,
) -> None:
    with pytest.raises(ValueError):
        zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, "")


# ------------------------------------------------------------------ #
#  Additional structural tests                                         #
# ------------------------------------------------------------------ #


def test_proof_fields_are_lowercase_hex(
    zkp_protocol: ZKPProtocol, fresh_nonce: str
) -> None:
    proof = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, fresh_nonce)
    for field_val in (proof.commitment, proof.challenge, proof.response, proof.nonce):
        assert field_val == field_val.lower(), f"Field not lowercase: {field_val[:16]}..."


def test_commitment_length_is_64(
    zkp_protocol: ZKPProtocol, fresh_nonce: str
) -> None:
    proof = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, fresh_nonce)
    assert len(proof.commitment) == 64


def test_challenge_length_is_64(
    zkp_protocol: ZKPProtocol, fresh_nonce: str
) -> None:
    proof = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, fresh_nonce)
    assert len(proof.challenge) == 64


def test_get_verification_key_returns_32_bytes(
    zkp_protocol: ZKPProtocol,
) -> None:
    vk = zkp_protocol.get_verification_key()
    assert isinstance(vk, bytes)
    assert len(vk) == 32


def test_verification_key_differs_from_prover_key(
    zkp_protocol: ZKPProtocol,
) -> None:
    """signing_key is HKDF-derived — it must differ from prover_key."""
    vk = zkp_protocol.get_verification_key()
    assert vk != zkp_protocol._prover_key


def test_prove_does_not_expose_sensitive_data(
    zkp_protocol: ZKPProtocol,
) -> None:
    """
    Sensitive attribute values must not appear literally in any proof field.
    The proof is a cryptographic commitment — not a data disclosure.
    """
    nonce = secrets.token_hex(16)
    proof = zkp_protocol.prove("eligible_for_claim", FULL_PATIENT_RECORD, nonce)

    sensitive_values = [
        "chronic_respiratory",
        "asthma",
        "123-45-6789",
        "Jane Doe",
        "1989-03-15",
    ]
    proof_blob = (
        proof.commitment + proof.challenge + proof.response + proof.statement
    )
    for val in sensitive_values:
        assert val not in proof_blob, (
            f"Sensitive value {val!r} found in proof fields"
        )


def test_proof_serialise_deserialise_roundtrip(
    zkp_protocol: ZKPProtocol, fresh_nonce: str
) -> None:
    """ZKPProof.to_dict() / from_dict() roundtrip must preserve all fields."""
    proof = zkp_protocol.prove("insurance_active", MINIMAL_PATIENT_RECORD, fresh_nonce)
    reconstructed = ZKPProof.from_dict(proof.to_dict())
    assert reconstructed == proof
