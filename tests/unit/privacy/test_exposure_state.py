"""
Unit tests for acso.privacy.exposure_state.ExposureLedgerManager.

Test IDs
--------
U-EXP-01  Fresh subject has no recorded facts
U-EXP-02  add_fact records a new fact
U-EXP-03  add_fact is idempotent (absorbing state)
U-EXP-04  contains_fact is False for an unknown fact
U-EXP-05  facts_for_subject returns a copy, not a live reference
U-EXP-06  Subjects are tracked independently
U-EXP-07  check() allows DP against an unknown fact
U-EXP-08  check() rejects DP against an already-known fact
U-EXP-09  check() records a novel SD/ZKP fact and reports newly_disclosed
U-EXP-10  check() reports known_redundant for a repeated SD/ZKP fact
U-EXP-11  check() does not mutate the ledger for a rejected DP request
U-EXP-12  check() is not_applicable for PLAIN and BLOCKED, regardless of state
U-EXP-13  Empty subject_id/fact_id raise ValueError on every public method
"""

from __future__ import annotations

import pytest

from acso.message.format import SecurityMode
from acso.privacy.exposure_state import ExposureLedgerManager


@pytest.fixture()
def ledger() -> ExposureLedgerManager:
    return ExposureLedgerManager()


def test_u_exp_01_fresh_subject_has_no_recorded_facts(
    ledger: ExposureLedgerManager,
) -> None:
    """U-EXP-01: Fresh subject has no recorded facts."""
    assert ledger.facts_for_subject("subject-a") == set()
    assert ledger.contains_fact("subject-a", "attr:diagnosis") is False


def test_u_exp_02_add_fact_records_a_new_fact(
    ledger: ExposureLedgerManager,
) -> None:
    """U-EXP-02: add_fact records a new fact."""
    ledger.add_fact("subject-a", "attr:diagnosis")
    assert ledger.contains_fact("subject-a", "attr:diagnosis") is True


def test_u_exp_03_add_fact_is_idempotent(
    ledger: ExposureLedgerManager,
) -> None:
    """U-EXP-03: add_fact is idempotent (absorbing state)."""
    ledger.add_fact("subject-a", "attr:diagnosis")
    ledger.add_fact("subject-a", "attr:diagnosis")
    assert ledger.facts_for_subject("subject-a") == {"attr:diagnosis"}


def test_u_exp_04_contains_fact_false_for_unknown_fact(
    ledger: ExposureLedgerManager,
) -> None:
    """U-EXP-04: contains_fact is False for an unknown fact."""
    ledger.add_fact("subject-a", "attr:diagnosis")
    assert ledger.contains_fact("subject-a", "attr:ssn") is False


def test_u_exp_05_facts_for_subject_returns_a_copy(
    ledger: ExposureLedgerManager,
) -> None:
    """U-EXP-05: facts_for_subject returns a copy, not a live reference."""
    ledger.add_fact("subject-a", "attr:diagnosis")
    snapshot = ledger.facts_for_subject("subject-a")
    snapshot.add("attr:ssn")

    assert ledger.contains_fact("subject-a", "attr:ssn") is False
    assert ledger.facts_for_subject("subject-a") == {"attr:diagnosis"}


def test_u_exp_06_subjects_tracked_independently(
    ledger: ExposureLedgerManager,
) -> None:
    """U-EXP-06: Subjects are tracked independently."""
    ledger.add_fact("subject-a", "attr:diagnosis")
    ledger.add_fact("subject-b", "attr:ssn")

    assert ledger.facts_for_subject("subject-a") == {"attr:diagnosis"}
    assert ledger.facts_for_subject("subject-b") == {"attr:ssn"}


def test_u_exp_07_check_allows_dp_against_unknown_fact(
    ledger: ExposureLedgerManager,
) -> None:
    """U-EXP-07: check() allows DP against an unknown fact."""
    feasible, rationale = ledger.check(SecurityMode.DP, "subject-a", "attr:income")
    assert feasible is True
    assert rationale == "not_applicable"
    # DP does not itself add to the exposure ledger.
    assert ledger.contains_fact("subject-a", "attr:income") is False


def test_u_exp_08_check_rejects_dp_against_known_fact(
    ledger: ExposureLedgerManager,
) -> None:
    """U-EXP-08: check() rejects DP against an already-known fact."""
    ledger.add_fact("subject-a", "attr:income")

    feasible, rationale = ledger.check(SecurityMode.DP, "subject-a", "attr:income")
    assert feasible is False
    assert rationale == "already_exactly_known"


def test_u_exp_09_check_records_novel_sd_zkp_fact(
    ledger: ExposureLedgerManager,
) -> None:
    """U-EXP-09: check() records a novel SD/ZKP fact and reports newly_disclosed."""
    feasible, rationale = ledger.check(SecurityMode.SD, "subject-a", "attr:diagnosis")
    assert feasible is True
    assert rationale == "newly_disclosed"
    assert ledger.contains_fact("subject-a", "attr:diagnosis") is True

    feasible, rationale = ledger.check(
        SecurityMode.ZKP, "subject-b", "pred:eligible_for_claim:true"
    )
    assert feasible is True
    assert rationale == "newly_disclosed"
    assert ledger.contains_fact("subject-b", "pred:eligible_for_claim:true") is True


def test_u_exp_10_check_reports_known_redundant_for_repeat(
    ledger: ExposureLedgerManager,
) -> None:
    """U-EXP-10: check() reports known_redundant for a repeated SD/ZKP fact."""
    ledger.check(SecurityMode.SD, "subject-a", "attr:diagnosis")

    feasible, rationale = ledger.check(SecurityMode.SD, "subject-a", "attr:diagnosis")
    assert feasible is True
    assert rationale == "known_redundant"

    feasible, rationale = ledger.check(SecurityMode.ZKP, "subject-a", "attr:diagnosis")
    assert feasible is True
    assert rationale == "known_redundant"


def test_u_exp_11_check_does_not_mutate_on_rejected_dp(
    ledger: ExposureLedgerManager,
) -> None:
    """U-EXP-11: check() does not mutate the ledger for a rejected DP request."""
    ledger.add_fact("subject-a", "attr:income")
    before = ledger.facts_for_subject("subject-a")

    ledger.check(SecurityMode.DP, "subject-a", "attr:income")

    assert ledger.facts_for_subject("subject-a") == before


def test_u_exp_12_check_not_applicable_for_plain_and_blocked(
    ledger: ExposureLedgerManager,
) -> None:
    """U-EXP-12: check() is not_applicable for PLAIN and BLOCKED, regardless of state."""
    feasible, rationale = ledger.check(SecurityMode.PLAIN, "subject-a", "attr:diagnosis")
    assert (feasible, rationale) == (True, "not_applicable")
    assert ledger.contains_fact("subject-a", "attr:diagnosis") is False

    ledger.add_fact("subject-a", "attr:diagnosis")
    feasible, rationale = ledger.check(SecurityMode.BLOCKED, "subject-a", "attr:diagnosis")
    assert (feasible, rationale) == (True, "not_applicable")


@pytest.mark.parametrize(
    "method_name, args",
    [
        ("add_fact", ("", "attr:diagnosis")),
        ("add_fact", ("subject-a", "")),
        ("contains_fact", ("", "attr:diagnosis")),
        ("contains_fact", ("subject-a", "")),
        ("facts_for_subject", ("",)),
        ("check", (SecurityMode.DP, "", "attr:diagnosis")),
        ("check", (SecurityMode.DP, "subject-a", "")),
    ],
)
def test_u_exp_13_empty_identifiers_raise_value_error(
    ledger: ExposureLedgerManager,
    method_name: str,
    args: tuple[object, ...],
) -> None:
    """U-EXP-13: Empty subject_id/fact_id raise ValueError on every public method."""
    method = getattr(ledger, method_name)
    with pytest.raises(ValueError):
        method(*args)
