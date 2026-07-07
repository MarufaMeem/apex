"""
Unit tests for acso.privacy.ledger.PrivacyBudgetLedger.

Test IDs
--------
U-DPL-01  Fresh subject has zero consumption
U-DPL-02  Single consume updates ledger
U-DPL-03  Sequential consumes sum epsilon
U-DPL-04  Remaining budget decreases correctly
U-DPL-05  BudgetExhausted raised before exceeding budget
U-DPL-06  Failed consume does not modify ledger
U-DPL-07  Subjects tracked independently
U-DPL-08  Exact budget limit is permitted
U-DPL-09  Remaining budget reaches zero exactly
U-DPL-10  Ledger remains internally consistent after many operations
U-DPL-11  remaining() matches remaining_budget() for a fresh subject
U-DPL-12  remaining() reflects consume()'s effect without mutating state
U-DPL-13  remaining() rejects an empty domain
"""

from __future__ import annotations

import pytest

from acso.core.exceptions import BudgetExhausted
from acso.privacy.ledger import PrivacyBudgetLedger


@pytest.fixture()
def ledger() -> PrivacyBudgetLedger:
    return PrivacyBudgetLedger(max_budget=10.0)


def test_u_dpl_01_fresh_subject_has_zero_consumption(
    ledger: PrivacyBudgetLedger,
) -> None:
    """U-DPL-01: Fresh subject has zero consumption."""
    assert ledger.consumed_budget("subject-a") == 0.0
    assert ledger.remaining_budget("subject-a") == 10.0


def test_u_dpl_02_single_consume_updates_ledger(
    ledger: PrivacyBudgetLedger,
) -> None:
    """U-DPL-02: Single consume updates ledger."""
    ledger.consume("subject-a", 2.5)
    assert ledger.consumed_budget("subject-a") == 2.5


def test_u_dpl_03_sequential_consumes_sum_epsilon(
    ledger: PrivacyBudgetLedger,
) -> None:
    """U-DPL-03: Sequential consumes sum epsilon."""
    ledger.consume("subject-a", 1.0)
    ledger.consume("subject-a", 2.0)
    ledger.consume("subject-a", 0.5)
    assert ledger.consumed_budget("subject-a") == pytest.approx(3.5)


def test_u_dpl_04_remaining_budget_decreases_correctly(
    ledger: PrivacyBudgetLedger,
) -> None:
    """U-DPL-04: Remaining budget decreases correctly."""
    ledger.consume("subject-a", 3.0)
    assert ledger.remaining_budget("subject-a") == pytest.approx(7.0)


def test_u_dpl_05_budget_exhausted_raised_before_exceeding(
    ledger: PrivacyBudgetLedger,
) -> None:
    """U-DPL-05: BudgetExhausted raised before exceeding budget."""
    ledger.consume("subject-a", 9.0)

    with pytest.raises(BudgetExhausted) as exc_info:
        ledger.consume("subject-a", 2.0)

    assert exc_info.value.subject_id == "subject-a"
    assert exc_info.value.consumed == pytest.approx(9.0)
    assert exc_info.value.ceiling == pytest.approx(10.0)


def test_u_dpl_06_failed_consume_does_not_modify_ledger(
    ledger: PrivacyBudgetLedger,
) -> None:
    """U-DPL-06: Failed consume does not modify ledger."""
    ledger.consume("subject-a", 8.0)

    with pytest.raises(BudgetExhausted):
        ledger.consume("subject-a", 5.0)

    assert ledger.consumed_budget("subject-a") == pytest.approx(8.0)
    assert ledger.remaining_budget("subject-a") == pytest.approx(2.0)


def test_u_dpl_07_subjects_tracked_independently(
    ledger: PrivacyBudgetLedger,
) -> None:
    """U-DPL-07: Subjects tracked independently."""
    ledger.consume("subject-a", 4.0)
    ledger.consume("subject-b", 1.5)

    assert ledger.consumed_budget("subject-a") == pytest.approx(4.0)
    assert ledger.consumed_budget("subject-b") == pytest.approx(1.5)
    assert ledger.remaining_budget("subject-a") == pytest.approx(6.0)
    assert ledger.remaining_budget("subject-b") == pytest.approx(8.5)


def test_u_dpl_08_exact_budget_limit_is_permitted(
    ledger: PrivacyBudgetLedger,
) -> None:
    """U-DPL-08: Exact budget limit is permitted."""
    ledger.consume("subject-a", 6.0)
    ledger.consume("subject-a", 4.0)
    assert ledger.consumed_budget("subject-a") == pytest.approx(10.0)


def test_u_dpl_09_remaining_budget_reaches_zero_exactly(
    ledger: PrivacyBudgetLedger,
) -> None:
    """U-DPL-09: Remaining budget reaches zero exactly."""
    ledger.consume("subject-a", 10.0)
    assert ledger.remaining_budget("subject-a") == pytest.approx(0.0)


def test_u_dpl_10_ledger_consistent_after_many_operations(
    ledger: PrivacyBudgetLedger,
) -> None:
    """U-DPL-10: Ledger remains internally consistent after many operations."""
    subjects = [f"subject-{index}" for index in range(5)]
    expected: dict[str, float] = {subject: 0.0 for subject in subjects}

    for index in range(20):
        subject = subjects[index % len(subjects)]
        epsilon = 0.25
        ledger.consume(subject, epsilon)
        expected[subject] += epsilon

    for subject in subjects:
        assert ledger.consumed_budget(subject) == pytest.approx(expected[subject])
        assert ledger.remaining_budget(subject) == pytest.approx(
            ledger.max_budget - expected[subject]
        )
        snapshot = ledger.snapshot(subject)
        assert snapshot.consumed == pytest.approx(expected[subject])
        assert snapshot.remaining == pytest.approx(
            ledger.max_budget - expected[subject]
        )


def test_u_dpl_11_remaining_matches_remaining_budget_for_fresh_subject(
    ledger: PrivacyBudgetLedger,
) -> None:
    """U-DPL-11: remaining() matches remaining_budget() for a fresh subject."""
    assert ledger.remaining("subject-a", "medical") == pytest.approx(
        ledger.remaining_budget("subject-a")
    )
    assert ledger.remaining("subject-a", "medical") == pytest.approx(10.0)


def test_u_dpl_12_remaining_reflects_consume_without_mutating_state(
    ledger: PrivacyBudgetLedger,
) -> None:
    """U-DPL-12: remaining() reflects consume()'s effect without mutating state."""
    ledger.consume("subject-a", 3.0)

    before = ledger.remaining("subject-a", "medical")
    assert before == pytest.approx(7.0)

    # Calling remaining() again must not itself consume budget.
    after = ledger.remaining("subject-a", "medical")
    assert after == pytest.approx(before)
    assert ledger.consumed_budget("subject-a") == pytest.approx(3.0)

    # Different domain strings currently report the same value, since
    # this ledger tracks one global budget per subject (see the
    # docstring note on PrivacyBudgetLedger.remaining()).
    assert ledger.remaining("subject-a", "financial") == pytest.approx(before)


def test_u_dpl_13_remaining_rejects_empty_domain(
    ledger: PrivacyBudgetLedger,
) -> None:
    """U-DPL-13: remaining() rejects an empty domain."""
    with pytest.raises(ValueError):
        ledger.remaining("subject-a", "")
