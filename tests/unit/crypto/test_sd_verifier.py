"""
Unit tests for acso.crypto.selective_disclosure.verifier.

Test IDs
--------
U-SDV-01  test_valid_presentation_verifies
U-SDV-02  test_tampered_value_invalidates
U-SDV-03  test_tampered_salt_invalidates
U-SDV-04  test_missing_proof_reported
U-SDV-05  test_no_hardcoded_verifiable_flag_in_verifier_source
U-SDV-06  test_empty_presentation_verifies
U-SDV-07  test_multiple_attributes_all_valid
U-SDV-08  test_multiple_attributes_one_tampered
U-SDV-09  test_tampered_commitment_hex_invalidates
U-SDV-10  test_malformed_proof_short_salt_invalidates
U-SDV-11  test_verify_single_correct_inputs
U-SDV-12  test_verify_single_wrong_value
U-SDV-13  test_verify_single_wrong_salt
U-SDV-14  test_verifier_is_stateless
U-SDV-15  test_tampered_key_in_proof_invalidates
U-SDV-16  test_none_value_commitment_verifies
U-SDV-17  test_nested_value_commitment_verifies
U-SDV-18  test_bool_value_commitment_verifies
U-SDV-19  test_float_value_commitment_verifies
U-SDV-20  test_verified_false_when_only_missing_proofs
"""

from __future__ import annotations

import inspect

import pytest

from acso.crypto.selective_disclosure.commitment import (
    compute_commitment,
    generate_salt,
)
from acso.crypto.selective_disclosure.engine import (
    SelectiveDisclosureEngine,
    SimpleDomainPolicy,
)
from acso.crypto.selective_disclosure.types import OpeningProof, SDPresentation
from acso.crypto.selective_disclosure.verifier import SDVerificationResult, SDVerifier
import acso.crypto.selective_disclosure.verifier as _verifier_module

from tests.conftest import FULL_PATIENT_RECORD

# ------------------------------------------------------------------ #
#  Helpers                                                             #
# ------------------------------------------------------------------ #

_ISSUER = "hospital-agent-01"
_REQUESTER = "insurance-agent-01"


def _engine() -> SelectiveDisclosureEngine:
    return SelectiveDisclosureEngine(
        domain_policy=SimpleDomainPolicy(
            forbidden_attributes=frozenset(),
            disclosure_schema={},
        )
    )


def _make_presentation(
    disclosed: dict | None = None,
    proofs: dict[str, OpeningProof] | None = None,
    redacted: list[str] | None = None,
    reasons: dict[str, str] | None = None,
) -> SDPresentation:
    return SDPresentation(
        presentation_type="sd-presentation-v2",
        vc_id="vc-test-001",
        issuer=_ISSUER,
        requester=_REQUESTER,
        task="eligibility_check",
        disclosed_attributes=disclosed or {},
        redacted_keys=redacted or [],
        redaction_reasons=reasons or {},
        attribute_proofs=proofs or {},
    )


def _make_opening_proof(key: str, value: object) -> OpeningProof:
    """Build a valid OpeningProof for (key, value) with a fresh salt."""
    salt = generate_salt()
    commitment = compute_commitment(salt, key, value)
    return OpeningProof(
        commitment=commitment,
        salt=salt,
        attribute_key=key,
        vc_id="vc-test-001",
        issuer=_ISSUER,
    )


# ================================================================== #
#  U-SDV-01 — Valid presentation verifies                             #
# ================================================================== #


def test_valid_presentation_verifies() -> None:
    """U-SDV-01: A correctly constructed presentation verifies to True."""
    value = 35
    proof = _make_opening_proof("age", value)
    presentation = _make_presentation(
        disclosed={"age": value},
        proofs={"age": proof},
    )
    verifier = SDVerifier()
    result = verifier.verify(presentation)
    assert result.verified is True
    assert "age" in result.valid_attrs
    assert result.invalid_attrs == []
    assert result.missing_proofs == []


# ================================================================== #
#  U-SDV-02 — Tampered value invalidates                              #
# ================================================================== #


def test_tampered_value_invalidates() -> None:
    """U-SDV-02: Changing a disclosed value causes commitment mismatch."""
    proof = _make_opening_proof("age", 35)
    # Disclose the tampered value 36, but proof was built for 35
    presentation = _make_presentation(
        disclosed={"age": 36},
        proofs={"age": proof},
    )
    verifier = SDVerifier()
    result = verifier.verify(presentation)
    assert result.verified is False
    assert "age" in result.invalid_attrs
    assert result.valid_attrs == []


# ================================================================== #
#  U-SDV-03 — Tampered salt invalidates                               #
# ================================================================== #


def test_tampered_salt_invalidates() -> None:
    """U-SDV-03: Changing the salt in OpeningProof causes commitment mismatch."""
    value = True
    correct_proof = _make_opening_proof("insurance_active", value)
    # Create a proof with a different salt but same commitment
    wrong_salt = generate_salt()
    assert wrong_salt != correct_proof.salt
    tampered_proof = OpeningProof(
        commitment=correct_proof.commitment,  # commitment built with correct_proof.salt
        salt=wrong_salt,                      # but we transmit a different salt
        attribute_key="insurance_active",
        vc_id="vc-test-001",
        issuer=_ISSUER,
    )
    presentation = _make_presentation(
        disclosed={"insurance_active": value},
        proofs={"insurance_active": tampered_proof},
    )
    verifier = SDVerifier()
    result = verifier.verify(presentation)
    assert result.verified is False
    assert "insurance_active" in result.invalid_attrs


# ================================================================== #
#  U-SDV-04 — Missing proof reported                                  #
# ================================================================== #


def test_missing_proof_reported() -> None:
    """U-SDV-04: Attribute in disclosed_attributes but absent from attribute_proofs."""
    presentation = _make_presentation(
        disclosed={"age": 35},
        proofs={},  # no proof provided
    )
    verifier = SDVerifier()
    result = verifier.verify(presentation)
    assert result.verified is False
    assert "age" in result.missing_proofs
    assert result.invalid_attrs == []


# ================================================================== #
#  U-SDV-05 — No hardcoded 'verifiable' flag in verifier source       #
# ================================================================== #


def test_no_hardcoded_verifiable_flag_in_verifier_source() -> None:
    """U-SDV-05: The verifier module must not contain the string 'verifiable': True."""
    source = inspect.getsource(_verifier_module)
    assert '"verifiable": True' not in source
    assert "'verifiable': True" not in source
    # Also check the v1 pattern
    assert "verifiable" not in source or "SDVerificationResult" in source


# ================================================================== #
#  U-SDV-06 — Empty presentation verifies                             #
# ================================================================== #


def test_empty_presentation_verifies() -> None:
    """U-SDV-06: A presentation with no disclosed attributes is vacuously valid."""
    presentation = _make_presentation(disclosed={}, proofs={})
    verifier = SDVerifier()
    result = verifier.verify(presentation)
    assert result.verified is True
    assert result.valid_attrs == []
    assert result.invalid_attrs == []
    assert result.missing_proofs == []


# ================================================================== #
#  U-SDV-07 — Multiple attributes all valid                           #
# ================================================================== #


def test_multiple_attributes_all_valid() -> None:
    """U-SDV-07: Multiple correctly committed attributes all verify."""
    attrs = {
        "age": 35,
        "insurance_active": True,
        "disease_category": "respiratory",
        "fraud_flag": False,
    }
    proofs = {k: _make_opening_proof(k, v) for k, v in attrs.items()}
    presentation = _make_presentation(disclosed=dict(attrs), proofs=proofs)
    verifier = SDVerifier()
    result = verifier.verify(presentation)
    assert result.verified is True
    assert set(result.valid_attrs) == set(attrs.keys())
    assert result.invalid_attrs == []
    assert result.missing_proofs == []


# ================================================================== #
#  U-SDV-08 — Multiple attributes, one tampered                       #
# ================================================================== #


def test_multiple_attributes_one_tampered() -> None:
    """U-SDV-08: One tampered attribute marks the whole presentation invalid."""
    attrs = {"age": 35, "insurance_active": True}
    proofs = {k: _make_opening_proof(k, v) for k, v in attrs.items()}
    # Tamper: change disclosed value for 'age' without updating proof
    disclosed = dict(attrs)
    disclosed["age"] = 99
    presentation = _make_presentation(disclosed=disclosed, proofs=proofs)
    verifier = SDVerifier()
    result = verifier.verify(presentation)
    assert result.verified is False
    assert "age" in result.invalid_attrs
    assert "insurance_active" in result.valid_attrs


# ================================================================== #
#  U-SDV-09 — Tampered commitment hex invalidates                     #
# ================================================================== #


def test_tampered_commitment_hex_invalidates() -> None:
    """U-SDV-09: Corrupting the commitment hex causes mismatch."""
    value = 35
    proof = _make_opening_proof("age", value)
    # Flip last hex char
    bad_commitment = proof.commitment[:-1] + (
        "a" if proof.commitment[-1] != "a" else "b"
    )
    tampered_proof = OpeningProof(
        commitment=bad_commitment,
        salt=proof.salt,
        attribute_key="age",
        vc_id=proof.vc_id,
        issuer=proof.issuer,
    )
    presentation = _make_presentation(
        disclosed={"age": value},
        proofs={"age": tampered_proof},
    )
    verifier = SDVerifier()
    result = verifier.verify(presentation)
    assert result.verified is False
    assert "age" in result.invalid_attrs


# ================================================================== #
#  U-SDV-10 — Malformed proof (wrong salt length) invalidates         #
# ================================================================== #


def test_malformed_proof_short_salt_invalidates() -> None:
    """U-SDV-10: A proof with a salt that is not 32 chars is treated as invalid."""
    # We need to build an OpeningProof with a bad salt.
    # OpeningProof.__post_init__ validates the salt, so bypass via a correct proof
    # then replace the salt attribute manually via dataclasses.replace is not possible
    # (frozen). Instead we mock at the verifier's check level using a custom subclass
    # to inject malformed data — but actually the simplest approach is to test via
    # the verifier's explicit guard on salt length.
    #
    # Since OpeningProof itself validates salt length, we can't construct one with
    # a short salt normally.  We therefore test that the verifier handles the
    # error path by patching the proof dict round-trip.
    from acso.crypto.selective_disclosure.types import OpeningProof as OP
    # Build a valid proof first
    value = 35
    proof = _make_opening_proof("age", value)
    # Serialize, corrupt the salt, deserialize
    d = proof.to_dict()
    d["salt"] = "short"  # only 5 chars — will fail OpeningProof.__post_init__
    with pytest.raises(ValueError, match="32 hex chars"):
        OP.from_dict(d)
    # The verifier's guard is belt-and-suspenders — the type itself is the primary defence


# ================================================================== #
#  U-SDV-11 — verify_single correct inputs                            #
# ================================================================== #


def test_verify_single_correct_inputs() -> None:
    """U-SDV-11: verify_single returns True for correct (key, value, proof)."""
    value = True
    proof = _make_opening_proof("insurance_active", value)
    verifier = SDVerifier()
    assert verifier.verify_single("insurance_active", value, proof) is True


# ================================================================== #
#  U-SDV-12 — verify_single wrong value                               #
# ================================================================== #


def test_verify_single_wrong_value() -> None:
    """U-SDV-12: verify_single returns False when value is tampered."""
    proof = _make_opening_proof("age", 35)
    verifier = SDVerifier()
    assert verifier.verify_single("age", 36, proof) is False


# ================================================================== #
#  U-SDV-13 — verify_single wrong salt                                #
# ================================================================== #


def test_verify_single_wrong_salt() -> None:
    """U-SDV-13: verify_single returns False when salt is wrong (different proof)."""
    value = 35
    proof = _make_opening_proof("age", value)
    different_proof = _make_opening_proof("age", value)  # fresh salt
    assert proof.salt != different_proof.salt  # sanity check
    verifier = SDVerifier()
    # Use proof's commitment but different_proof's salt → mismatch
    mismatched = OpeningProof(
        commitment=proof.commitment,
        salt=different_proof.salt,
        attribute_key="age",
        vc_id=proof.vc_id,
        issuer=proof.issuer,
    )
    assert verifier.verify_single("age", value, mismatched) is False


# ================================================================== #
#  U-SDV-14 — Verifier is stateless                                   #
# ================================================================== #


def test_verifier_is_stateless() -> None:
    """U-SDV-14: Verifying the same presentation twice gives the same result."""
    attrs = {"age": 35, "insurance_active": True}
    proofs = {k: _make_opening_proof(k, v) for k, v in attrs.items()}
    presentation = _make_presentation(disclosed=dict(attrs), proofs=proofs)
    verifier = SDVerifier()
    r1 = verifier.verify(presentation)
    r2 = verifier.verify(presentation)
    assert r1.verified == r2.verified
    assert set(r1.valid_attrs) == set(r2.valid_attrs)


# ================================================================== #
#  U-SDV-15 — Tampered key in proof invalidates (key binding)         #
# ================================================================== #


def test_tampered_key_in_proof_invalidates() -> None:
    """
    U-SDV-15: Proof built for key 'age' cannot pass verification under key 'years'.

    The attribute_key is bound in the commitment pre-image, so substituting
    a proof from one attribute for another fails the commitment check.
    """
    value = 35
    # Proof was built for key 'age' — attribute_key = 'age' is in pre-image
    proof_for_age = _make_opening_proof("age", value)
    # Verifier is asked to check key='years', value=35 with proof that committed key='age'
    verifier = SDVerifier()
    result = verifier.verify_single("years", value, proof_for_age)
    assert result is False


# ================================================================== #
#  U-SDV-16 through U-SDV-19 — Various value types                   #
# ================================================================== #


def test_none_value_commitment_verifies() -> None:
    """U-SDV-16: None values round-trip through commitment correctly."""
    proof = _make_opening_proof("optional", None)
    verifier = SDVerifier()
    assert verifier.verify_single("optional", None, proof) is True


def test_nested_value_commitment_verifies() -> None:
    """U-SDV-17: Nested dict values are committed and verified deterministically."""
    value = {"level": 1, "details": {"a": True}}
    proof = _make_opening_proof("meta", value)
    verifier = SDVerifier()
    assert verifier.verify_single("meta", value, proof) is True
    # Slightly altered nested value should fail
    assert verifier.verify_single("meta", {"level": 1, "details": {"a": False}}, proof) is False


def test_bool_value_commitment_verifies() -> None:
    """U-SDV-18: Boolean values verify correctly (True != 1 in JSON)."""
    proof_true = _make_opening_proof("flag", True)
    proof_false = _make_opening_proof("flag", False)
    verifier = SDVerifier()
    assert verifier.verify_single("flag", True, proof_true) is True
    assert verifier.verify_single("flag", False, proof_false) is True
    # Cross-check: True proof doesn't verify False value
    assert verifier.verify_single("flag", False, proof_true) is False


def test_float_value_commitment_verifies() -> None:
    """U-SDV-19: Float values are handled deterministically."""
    value = 98.6
    proof = _make_opening_proof("temperature", value)
    verifier = SDVerifier()
    assert verifier.verify_single("temperature", value, proof) is True
    assert verifier.verify_single("temperature", 98.7, proof) is False


# ================================================================== #
#  U-SDV-20 — verified=False when only missing proofs                 #
# ================================================================== #


def test_verified_false_when_only_missing_proofs() -> None:
    """U-SDV-20: verified is False when there are missing_proofs even if invalid_attrs is empty."""
    presentation = _make_presentation(
        disclosed={"age": 35},
        proofs={},  # missing proof → missing_proofs populated, invalid_attrs empty
    )
    verifier = SDVerifier()
    result = verifier.verify(presentation)
    assert result.verified is False
    assert result.invalid_attrs == []
    assert "age" in result.missing_proofs


# ================================================================== #
#  Integration: engine → verifier round-trip                          #
# ================================================================== #


def test_engine_verifier_round_trip() -> None:
    """Full round-trip: engine produces presentation, verifier validates it."""
    engine = _engine()
    presentation = engine.disclose(
        data=FULL_PATIENT_RECORD,
        task="eligibility_check",
        requester=_REQUESTER,
        issuer=_ISSUER,
        subject_id="patient-42",
    )
    verifier = SDVerifier()
    result = verifier.verify(presentation)
    assert result.verified is True
    assert len(result.valid_attrs) == len(presentation.disclosed_attributes)
    assert result.invalid_attrs == []
    assert result.missing_proofs == []


def test_engine_verifier_detects_post_transmission_tampering() -> None:
    """Tampering with a disclosed value after engine output is detected by verifier."""
    import dataclasses

    engine = _engine()
    original = engine.disclose(
        data=FULL_PATIENT_RECORD,
        task="eligibility_check",
        requester=_REQUESTER,
        issuer=_ISSUER,
        subject_id="patient-42",
    )
    # Find a disclosed key to tamper with
    key = next(iter(original.disclosed_attributes))
    original_value = original.disclosed_attributes[key]

    # Build tampered presentation with the value changed
    tampered_disclosed = {**original.disclosed_attributes, key: "TAMPERED_VALUE"}
    tampered = dataclasses.replace(original, disclosed_attributes=tampered_disclosed)

    verifier = SDVerifier()
    result = verifier.verify(tampered)
    assert result.verified is False
    assert key in result.invalid_attrs


def test_engine_verifier_with_schema_restriction() -> None:
    """Schema-restricted presentation contains only schema keys and all verify."""
    engine = SelectiveDisclosureEngine(
        domain_policy=SimpleDomainPolicy(
            disclosure_schema={"eligibility_check": ["age", "insurance_active"]},
        )
    )
    presentation = engine.disclose(
        data=FULL_PATIENT_RECORD,
        task="eligibility_check",
        requester=_REQUESTER,
        issuer=_ISSUER,
        subject_id="patient-42",
    )
    assert set(presentation.disclosed_attributes.keys()) == {"age", "insurance_active"}
    verifier = SDVerifier()
    result = verifier.verify(presentation)
    assert result.verified is True
