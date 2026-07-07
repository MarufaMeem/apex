"""
Unit tests for acso.crypto.selective_disclosure.engine.

Test IDs
--------
U-SD-01  test_salt_present_in_each_opening_proof
U-SD-02  test_disease_never_disclosed
U-SD-03  test_all_always_protect_keys_absent_from_disclosed
U-SD-04  test_policy_forbidden_key_not_disclosed
U-SD-05  test_schema_restriction_works
U-SD-06  test_redaction_reasons_populated
U-SD-07  test_no_schema_discloses_all_non_sensitive
U-SD-08  test_commitment_per_disclosed_attribute
U-SD-09  test_salts_are_unique_across_attributes
U-SD-10  test_salts_are_unique_across_calls
U-SD-11  test_vc_id_is_uuid_format
U-SD-12  test_vc_id_differs_per_call
U-SD-13  test_empty_credential_produces_empty_disclosure
U-SD-14  test_schema_unknown_task_discloses_all_non_sensitive
U-SD-15  test_combined_forbidden_and_schema
U-SD-16  test_attribute_proof_key_matches_attribute_name
U-SD-17  test_attribute_proof_issuer_matches
U-SD-18  test_redacted_keys_not_in_disclosed
U-SD-19  test_engine_raises_on_empty_task
U-SD-20  test_engine_raises_on_empty_requester
U-SD-21  test_issued_at_is_recent_timestamp
"""

from __future__ import annotations

import re
import time

import pytest

from acso.core.registry import SensitiveAttributeRegistry
from acso.crypto.selective_disclosure.engine import (
    SelectiveDisclosureEngine,
    SimpleDomainPolicy,
)
from tests.conftest import FULL_PATIENT_RECORD

# ------------------------------------------------------------------ #
#  Fixtures                                                            #
# ------------------------------------------------------------------ #

_ISSUER = "hospital-agent-01"
_REQUESTER = "insurance-agent-01"
_SUBJECT = "patient-42"

_UUID_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)


def _make_engine(
    forbidden: frozenset[str] | None = None,
    schema: dict[str, list[str]] | None = None,
) -> SelectiveDisclosureEngine:
    return SelectiveDisclosureEngine(
        domain_policy=SimpleDomainPolicy(
            forbidden_attributes=forbidden or frozenset(),
            disclosure_schema=schema or {},
        )
    )


def _disclose(
    engine: SelectiveDisclosureEngine | None = None,
    data: dict | None = None,
    task: str = "eligibility_check",
):
    if engine is None:
        engine = _make_engine()
    if data is None:
        data = FULL_PATIENT_RECORD
    return engine.disclose(
        data=data,
        task=task,
        requester=_REQUESTER,
        issuer=_ISSUER,
        subject_id=_SUBJECT,
    )


# ================================================================== #
#  U-SD-01 — Salt present in every OpeningProof                       #
# ================================================================== #


def test_salt_present_in_each_opening_proof() -> None:
    """U-SD-01: Every disclosed attribute has an OpeningProof with 32 hex salt."""
    presentation = _disclose()
    assert len(presentation.attribute_proofs) > 0, "Expected some disclosed attributes"
    for key, proof in presentation.attribute_proofs.items():
        assert len(proof.salt) == 32, f"Bad salt for key={key!r}"
        int(proof.salt, 16)  # must be valid hex


# ================================================================== #
#  U-SD-02 — disease never disclosed                                  #
# ================================================================== #


def test_disease_never_disclosed() -> None:
    """U-SD-02: 'disease' key from FULL_PATIENT_RECORD must not appear in disclosed_attributes."""
    assert "disease" in FULL_PATIENT_RECORD, "Fixture must contain 'disease'"
    presentation = _disclose()
    assert "disease" not in presentation.disclosed_attributes
    assert "disease" in presentation.redacted_keys
    assert presentation.redaction_reasons.get("disease") == "ALWAYS_PROTECTED"


# ================================================================== #
#  U-SD-03 — All ALWAYS_PROTECT keys absent                           #
# ================================================================== #


def test_all_always_protect_keys_absent_from_disclosed() -> None:
    """U-SD-03: Every key in ALWAYS_PROTECT is absent from disclosed_attributes."""
    presentation = _disclose()
    for key in SensitiveAttributeRegistry.ALWAYS_PROTECT:
        assert key not in presentation.disclosed_attributes, (
            f"ALWAYS_PROTECT key {key!r} found in disclosed_attributes"
        )


# ================================================================== #
#  U-SD-04 — Policy forbidden key not disclosed                       #
# ================================================================== #


def test_policy_forbidden_key_not_disclosed() -> None:
    """U-SD-04: forbidden_attributes keys are redacted with POLICY_FORBIDDEN reason."""
    engine = _make_engine(forbidden=frozenset({"policy_number", "treatment_active"}))
    presentation = _disclose(engine=engine)
    assert "policy_number" not in presentation.disclosed_attributes
    assert "treatment_active" not in presentation.disclosed_attributes
    assert presentation.redaction_reasons.get("policy_number") == "POLICY_FORBIDDEN"
    assert presentation.redaction_reasons.get("treatment_active") == "POLICY_FORBIDDEN"


# ================================================================== #
#  U-SD-05 — Schema restriction works                                 #
# ================================================================== #


def test_schema_restriction_works() -> None:
    """U-SD-05: Only schema-listed keys are disclosed when schema is present."""
    schema = {"eligibility_check": ["age", "insurance_active", "disease_category"]}
    engine = _make_engine(schema=schema)
    presentation = _disclose(engine=engine)

    allowed = {"age", "insurance_active", "disease_category"}
    for key in presentation.disclosed_attributes:
        assert key in allowed, f"Unexpected disclosed key: {key!r}"

    # fraud_flag exists in FULL_PATIENT_RECORD but is not in schema → redacted
    assert "fraud_flag" not in presentation.disclosed_attributes


# ================================================================== #
#  U-SD-06 — Redaction reasons populated                              #
# ================================================================== #


def test_redaction_reasons_populated() -> None:
    """U-SD-06: Every redacted key has a corresponding entry in redaction_reasons."""
    presentation = _disclose()
    for key in presentation.redacted_keys:
        assert key in presentation.redaction_reasons, (
            f"Redacted key {key!r} has no reason"
        )
    # Reasons must be one of the expected strings
    valid_reasons = {"ALWAYS_PROTECTED", "POLICY_FORBIDDEN", "NOT_IN_SCHEMA"}
    for key, reason in presentation.redaction_reasons.items():
        assert reason in valid_reasons, f"Unexpected reason {reason!r} for key {key!r}"


# ================================================================== #
#  U-SD-07 — No schema → disclose all non-sensitive                  #
# ================================================================== #


def test_no_schema_discloses_all_non_sensitive() -> None:
    """U-SD-07: Empty disclosure_schema → all non-ALWAYS_PROTECT keys are disclosed."""
    engine = _make_engine(schema={})
    presentation = _disclose(engine=engine)
    # Every key in FULL_PATIENT_RECORD that is not ALWAYS_PROTECT should be disclosed
    always_protect = SensitiveAttributeRegistry.ALWAYS_PROTECT
    for key in FULL_PATIENT_RECORD:
        if key not in always_protect:
            assert key in presentation.disclosed_attributes, (
                f"Non-sensitive key {key!r} unexpectedly redacted"
            )


# ================================================================== #
#  U-SD-08 — One commitment per disclosed attribute                   #
# ================================================================== #


def test_commitment_per_disclosed_attribute() -> None:
    """U-SD-08: Each disclosed attribute has exactly one OpeningProof."""
    presentation = _disclose()
    disclosed_keys = set(presentation.disclosed_attributes.keys())
    proof_keys = set(presentation.attribute_proofs.keys())
    assert disclosed_keys == proof_keys


# ================================================================== #
#  U-SD-09 — Salts are unique across attributes                       #
# ================================================================== #


def test_salts_unique_across_attributes() -> None:
    """U-SD-09: No two attributes share the same salt in a single presentation."""
    presentation = _disclose()
    salts = [proof.salt for proof in presentation.attribute_proofs.values()]
    assert len(salts) == len(set(salts)), "Duplicate salt found across attributes"


# ================================================================== #
#  U-SD-10 — Salts unique across calls                                #
# ================================================================== #


def test_salts_unique_across_calls() -> None:
    """U-SD-10: Same engine + same inputs produce different salts on each call."""
    engine = _make_engine()
    p1 = _disclose(engine=engine)
    p2 = _disclose(engine=engine)
    salts1 = {proof.salt for proof in p1.attribute_proofs.values()}
    salts2 = {proof.salt for proof in p2.attribute_proofs.values()}
    # With 128-bit entropy per salt, intersection should be empty
    assert salts1.isdisjoint(salts2), "Salt collision across calls"


# ================================================================== #
#  U-SD-11 — vc_id is UUID                                            #
# ================================================================== #


def test_vc_id_is_uuid_format() -> None:
    """U-SD-11: vc_id in the returned presentation matches UUID format."""
    presentation = _disclose()
    assert _UUID_PATTERN.match(presentation.vc_id), (
        f"vc_id {presentation.vc_id!r} is not a UUID"
    )


# ================================================================== #
#  U-SD-12 — vc_id differs per call                                   #
# ================================================================== #


def test_vc_id_differs_per_call() -> None:
    """U-SD-12: Each disclose() call produces a new vc_id."""
    engine = _make_engine()
    p1 = _disclose(engine=engine)
    p2 = _disclose(engine=engine)
    assert p1.vc_id != p2.vc_id


# ================================================================== #
#  U-SD-13 — Empty credential                                         #
# ================================================================== #


def test_empty_credential_produces_empty_disclosure() -> None:
    """U-SD-13: Disclosing an empty dict produces empty disclosed_attributes."""
    presentation = _disclose(data={})
    assert presentation.disclosed_attributes == {}
    assert presentation.redacted_keys == []
    assert presentation.attribute_proofs == {}


# ================================================================== #
#  U-SD-14 — Unknown task → treat as no schema                        #
# ================================================================== #


def test_schema_unknown_task_discloses_all_non_sensitive() -> None:
    """U-SD-14: Task not in schema → all non-ALWAYS_PROTECT keys are disclosed."""
    schema = {"known_task": ["age"]}
    engine = _make_engine(schema=schema)
    # "unknown_task" not in schema → behaves like no schema
    presentation = _disclose(engine=engine, task="unknown_task")
    always_protect = SensitiveAttributeRegistry.ALWAYS_PROTECT
    for key in FULL_PATIENT_RECORD:
        if key not in always_protect:
            assert key in presentation.disclosed_attributes


# ================================================================== #
#  U-SD-15 — Combined forbidden + schema                              #
# ================================================================== #


def test_combined_forbidden_and_schema() -> None:
    """U-SD-15: Both forbidden_attributes and schema are applied simultaneously."""
    schema = {"t": ["age", "insurance_active", "policy_number", "fraud_flag"]}
    engine = _make_engine(
        forbidden=frozenset({"policy_number"}),
        schema=schema,
    )
    presentation = _disclose(engine=engine, task="t")
    # policy_number: in schema but forbidden → POLICY_FORBIDDEN
    assert "policy_number" not in presentation.disclosed_attributes
    assert presentation.redaction_reasons.get("policy_number") == "POLICY_FORBIDDEN"
    # age/insurance_active/fraud_flag: in schema, not forbidden → disclosed
    assert "age" in presentation.disclosed_attributes
    assert "insurance_active" in presentation.disclosed_attributes


# ================================================================== #
#  U-SD-16 — OpeningProof.attribute_key matches attribute name        #
# ================================================================== #


def test_attribute_proof_key_matches_attribute_name() -> None:
    """U-SD-16: OpeningProof.attribute_key equals the dict key it was stored under."""
    presentation = _disclose()
    for key, proof in presentation.attribute_proofs.items():
        assert proof.attribute_key == key, (
            f"Proof attribute_key {proof.attribute_key!r} != dict key {key!r}"
        )


# ================================================================== #
#  U-SD-17 — OpeningProof.issuer matches                              #
# ================================================================== #


def test_attribute_proof_issuer_matches() -> None:
    """U-SD-17: Every OpeningProof carries the issuer passed to disclose()."""
    presentation = _disclose()
    for key, proof in presentation.attribute_proofs.items():
        assert proof.issuer == _ISSUER, (
            f"Proof for {key!r} has wrong issuer {proof.issuer!r}"
        )


# ================================================================== #
#  U-SD-18 — Redacted keys absent from disclosed                      #
# ================================================================== #


def test_redacted_keys_not_in_disclosed() -> None:
    """U-SD-18: No key appears in both redacted_keys and disclosed_attributes."""
    presentation = _disclose()
    overlap = set(presentation.redacted_keys) & set(presentation.disclosed_attributes)
    assert overlap == set(), f"Keys in both redacted and disclosed: {overlap}"


# ================================================================== #
#  U-SD-19 — Engine raises on empty task                              #
# ================================================================== #


def test_engine_raises_on_empty_task() -> None:
    """U-SD-19: disclose() raises ValueError for empty task."""
    engine = _make_engine()
    with pytest.raises(ValueError, match="task"):
        engine.disclose(
            data=FULL_PATIENT_RECORD,
            task="",
            requester=_REQUESTER,
            issuer=_ISSUER,
            subject_id=_SUBJECT,
        )


# ================================================================== #
#  U-SD-20 — Engine raises on empty requester                         #
# ================================================================== #


def test_engine_raises_on_empty_requester() -> None:
    """U-SD-20: disclose() raises ValueError for empty requester."""
    engine = _make_engine()
    with pytest.raises(ValueError, match="requester"):
        engine.disclose(
            data=FULL_PATIENT_RECORD,
            task="eligibility_check",
            requester="",
            issuer=_ISSUER,
            subject_id=_SUBJECT,
        )


# ================================================================== #
#  U-SD-21 — issued_at is a recent Unix timestamp                     #
# ================================================================== #


def test_issued_at_is_recent_timestamp() -> None:
    """U-SD-21: issued_at is within 5 seconds of time.time()."""
    before = time.time()
    presentation = _disclose()
    after = time.time()
    assert before <= presentation.issued_at <= after + 0.1
