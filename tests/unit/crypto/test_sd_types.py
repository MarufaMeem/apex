"""
Unit tests for acso.crypto.selective_disclosure.types.

Covers OpeningProof and SDPresentation construction, validation,
serialisation, and convenience properties.

Test IDs
--------
T-SD-TYPE-01  OpeningProof accepts valid fields
T-SD-TYPE-02  OpeningProof rejects short commitment
T-SD-TYPE-03  OpeningProof rejects long commitment
T-SD-TYPE-04  OpeningProof rejects short salt
T-SD-TYPE-05  OpeningProof rejects empty attribute_key
T-SD-TYPE-06  OpeningProof rejects empty vc_id
T-SD-TYPE-07  OpeningProof rejects empty issuer
T-SD-TYPE-08  OpeningProof round-trips through to_dict / from_dict
T-SD-TYPE-09  OpeningProof default presentation_version is acso-sd-v2
T-SD-TYPE-10  SDPresentation accepts valid fields
T-SD-TYPE-11  SDPresentation defaults produce empty collections
T-SD-TYPE-12  SDPresentation round-trips through to_dict / from_dict
T-SD-TYPE-13  SDPresentation.disclosed_count property
T-SD-TYPE-14  SDPresentation.redacted_count property
T-SD-TYPE-15  SDPresentation preserves nested OpeningProof on round-trip
"""

from __future__ import annotations

import pytest

from acso.crypto.selective_disclosure.types import OpeningProof, SDPresentation


# ------------------------------------------------------------------ #
#  Helpers                                                             #
# ------------------------------------------------------------------ #


def _valid_opening_proof(
    key: str = "insurance_active",
    commitment: str = "a" * 64,
    salt: str = "b" * 32,
    vc_id: str = "vc-001",
    issuer: str = "hospital-agent",
) -> OpeningProof:
    return OpeningProof(
        commitment=commitment,
        salt=salt,
        attribute_key=key,
        vc_id=vc_id,
        issuer=issuer,
    )


def _valid_presentation(**kwargs: object) -> SDPresentation:
    defaults: dict = {
        "presentation_type": "sd-presentation-v2",
        "vc_id": "vc-001",
        "issuer": "hospital-agent",
        "requester": "insurance-agent",
        "task": "eligibility_check",
    }
    defaults.update(kwargs)
    return SDPresentation(**defaults)


# ================================================================== #
#  OpeningProof tests                                                  #
# ================================================================== #


def test_opening_proof_valid_fields() -> None:
    """T-SD-TYPE-01: OpeningProof accepts valid fields."""
    proof = _valid_opening_proof()
    assert proof.commitment == "a" * 64
    assert proof.salt == "b" * 32
    assert proof.attribute_key == "insurance_active"
    assert proof.vc_id == "vc-001"
    assert proof.issuer == "hospital-agent"
    assert proof.presentation_version == "acso-sd-v2"


def test_opening_proof_rejects_short_commitment() -> None:
    """T-SD-TYPE-02: OpeningProof rejects commitment shorter than 64 chars."""
    with pytest.raises(ValueError, match="64 hex chars"):
        OpeningProof(
            commitment="a" * 63,
            salt="b" * 32,
            attribute_key="age",
            vc_id="vc-001",
            issuer="hospital",
        )


def test_opening_proof_rejects_long_commitment() -> None:
    """T-SD-TYPE-03: OpeningProof rejects commitment longer than 64 chars."""
    with pytest.raises(ValueError, match="64 hex chars"):
        OpeningProof(
            commitment="a" * 65,
            salt="b" * 32,
            attribute_key="age",
            vc_id="vc-001",
            issuer="hospital",
        )


def test_opening_proof_rejects_short_salt() -> None:
    """T-SD-TYPE-04: OpeningProof rejects salt shorter than 32 chars."""
    with pytest.raises(ValueError, match="32 hex chars"):
        OpeningProof(
            commitment="a" * 64,
            salt="b" * 31,
            attribute_key="age",
            vc_id="vc-001",
            issuer="hospital",
        )


def test_opening_proof_rejects_empty_attribute_key() -> None:
    """T-SD-TYPE-05: OpeningProof rejects empty attribute_key."""
    with pytest.raises(ValueError, match="attribute_key"):
        OpeningProof(
            commitment="a" * 64,
            salt="b" * 32,
            attribute_key="",
            vc_id="vc-001",
            issuer="hospital",
        )


def test_opening_proof_rejects_empty_vc_id() -> None:
    """T-SD-TYPE-06: OpeningProof rejects empty vc_id."""
    with pytest.raises(ValueError, match="vc_id"):
        OpeningProof(
            commitment="a" * 64,
            salt="b" * 32,
            attribute_key="age",
            vc_id="",
            issuer="hospital",
        )


def test_opening_proof_rejects_empty_issuer() -> None:
    """T-SD-TYPE-07: OpeningProof rejects empty issuer."""
    with pytest.raises(ValueError, match="issuer"):
        OpeningProof(
            commitment="a" * 64,
            salt="b" * 32,
            attribute_key="age",
            vc_id="vc-001",
            issuer="",
        )


def test_opening_proof_round_trip() -> None:
    """T-SD-TYPE-08: OpeningProof round-trips through to_dict / from_dict."""
    original = _valid_opening_proof()
    restored = OpeningProof.from_dict(original.to_dict())
    assert restored == original


def test_opening_proof_default_presentation_version() -> None:
    """T-SD-TYPE-09: Default presentation_version is 'acso-sd-v2'."""
    proof = _valid_opening_proof()
    assert proof.presentation_version == "acso-sd-v2"


# ================================================================== #
#  SDPresentation tests                                                #
# ================================================================== #


def test_sd_presentation_valid_fields() -> None:
    """T-SD-TYPE-10: SDPresentation accepts valid fields."""
    p = _valid_presentation()
    assert p.presentation_type == "sd-presentation-v2"
    assert p.vc_id == "vc-001"
    assert p.issuer == "hospital-agent"
    assert p.requester == "insurance-agent"
    assert p.task == "eligibility_check"


def test_sd_presentation_defaults_empty_collections() -> None:
    """T-SD-TYPE-11: SDPresentation defaults to empty collections."""
    p = _valid_presentation()
    assert p.disclosed_attributes == {}
    assert p.redacted_keys == []
    assert p.redaction_reasons == {}
    assert p.attribute_proofs == {}
    assert p.issued_at == 0.0
    assert p.presentation_version == "acso-sd-v2"


def test_sd_presentation_round_trip_empty() -> None:
    """T-SD-TYPE-12: SDPresentation round-trips through to_dict / from_dict (empty case)."""
    original = _valid_presentation()
    restored = SDPresentation.from_dict(original.to_dict())
    assert restored.presentation_type == original.presentation_type
    assert restored.vc_id == original.vc_id
    assert restored.disclosed_attributes == original.disclosed_attributes
    assert restored.redacted_keys == original.redacted_keys


def test_sd_presentation_disclosed_count() -> None:
    """T-SD-TYPE-13: disclosed_count property returns correct value."""
    proof = _valid_opening_proof()
    p = _valid_presentation(
        disclosed_attributes={"age": 35, "insurance_active": True},
        attribute_proofs={"age": proof, "insurance_active": proof},
    )
    assert p.disclosed_count == 2


def test_sd_presentation_redacted_count() -> None:
    """T-SD-TYPE-14: redacted_count property returns correct value."""
    p = _valid_presentation(
        redacted_keys=["disease", "ssn", "name"],
        redaction_reasons={
            "disease": "ALWAYS_PROTECTED",
            "ssn": "ALWAYS_PROTECTED",
            "name": "ALWAYS_PROTECTED",
        },
    )
    assert p.redacted_count == 3


def test_sd_presentation_round_trip_with_proofs() -> None:
    """T-SD-TYPE-15: SDPresentation preserves nested OpeningProof on round-trip."""
    proof = _valid_opening_proof(key="age", commitment="c" * 64, salt="d" * 32)
    original = _valid_presentation(
        disclosed_attributes={"age": 35},
        attribute_proofs={"age": proof},
        redacted_keys=["disease"],
        redaction_reasons={"disease": "ALWAYS_PROTECTED"},
        issued_at=1_700_000_000.0,
    )
    restored = SDPresentation.from_dict(original.to_dict())
    assert restored.disclosed_attributes == {"age": 35}
    assert restored.redacted_keys == ["disease"]
    assert restored.issued_at == 1_700_000_000.0
    assert "age" in restored.attribute_proofs
    restored_proof = restored.attribute_proofs["age"]
    assert restored_proof.commitment == "c" * 64
    assert restored_proof.salt == "d" * 32
    assert restored_proof.attribute_key == "age"
