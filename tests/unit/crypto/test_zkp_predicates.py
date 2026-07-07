"""
Unit tests for acso.crypto.zkp.predicates.

Covers:
  - Each concrete predicate: evaluate() and required_keys()
  - Factory get_predicate() correctness and error handling
  - EligibilityCheck does not access sensitive attributes directly
"""

from __future__ import annotations

import pytest

from acso.core.exceptions import UnknownStatementError
from acso.core.registry import SensitiveAttributeRegistry
from acso.crypto.zkp.predicates import (
    AgeMinimumCheck,
    DiagnosisCoverageCheck,
    EligibilityCheck,
    FraudIndicatorCheck,
    InsuranceActiveCheck,
    get_predicate,
    registered_statements,
)


# ------------------------------------------------------------------ #
#  InsuranceActiveCheck                                                #
# ------------------------------------------------------------------ #


class TestInsuranceActiveCheck:
    def test_true_when_active(self) -> None:
        p = InsuranceActiveCheck()
        assert p.evaluate({"insurance_active": True}) is True

    def test_false_when_inactive(self) -> None:
        p = InsuranceActiveCheck()
        assert p.evaluate({"insurance_active": False}) is False

    def test_required_keys(self) -> None:
        assert InsuranceActiveCheck().required_keys() == frozenset({"insurance_active"})


# ------------------------------------------------------------------ #
#  AgeMinimumCheck                                                     #
# ------------------------------------------------------------------ #


class TestAgeMinimumCheck:
    def test_meets_minimum(self) -> None:
        p = AgeMinimumCheck(minimum=18)
        assert p.evaluate({"age": 18}) is True
        assert p.evaluate({"age": 65}) is True

    def test_below_minimum(self) -> None:
        p = AgeMinimumCheck(minimum=18)
        assert p.evaluate({"age": 17}) is False
        assert p.evaluate({"age": 0}) is False

    def test_required_keys(self) -> None:
        assert AgeMinimumCheck(18).required_keys() == frozenset({"age"})

    def test_negative_minimum_raises(self) -> None:
        with pytest.raises(ValueError):
            AgeMinimumCheck(minimum=-1)


# ------------------------------------------------------------------ #
#  EligibilityCheck                                                    #
# ------------------------------------------------------------------ #


class TestEligibilityCheck:
    def test_eligible_with_active_insurance_and_adult_age(self) -> None:
        p = EligibilityCheck()
        assert p.evaluate({"insurance_active": True, "age": 25}) is True

    def test_ineligible_if_insurance_inactive(self) -> None:
        p = EligibilityCheck()
        assert p.evaluate({"insurance_active": False, "age": 25}) is False

    def test_ineligible_if_underage(self) -> None:
        p = EligibilityCheck()
        assert p.evaluate({"insurance_active": True, "age": 17}) is False

    def test_ineligible_if_age_exactly_18(self) -> None:
        """Age boundary: 18 is eligible."""
        p = EligibilityCheck()
        assert p.evaluate({"insurance_active": True, "age": 18}) is True

    def test_required_keys_does_not_include_sensitive(self) -> None:
        """EligibilityCheck must not require any ALWAYS_PROTECT key."""
        p = EligibilityCheck()
        intersection = p.required_keys() & SensitiveAttributeRegistry.ALWAYS_PROTECT
        assert len(intersection) == 0, (
            f"EligibilityCheck.required_keys() includes sensitive keys: {intersection}"
        )

    def test_required_keys(self) -> None:
        assert EligibilityCheck().required_keys() == frozenset(
            {"insurance_active", "age"}
        )


# ------------------------------------------------------------------ #
#  DiagnosisCoverageCheck                                              #
# ------------------------------------------------------------------ #


class TestDiagnosisCoverageCheck:
    def test_covered_category(self) -> None:
        p = DiagnosisCoverageCheck()
        assert p.evaluate({"disease_category": "respiratory"}) is True
        assert p.evaluate({"disease_category": "cardiovascular"}) is True

    def test_uncovered_category(self) -> None:
        p = DiagnosisCoverageCheck()
        assert p.evaluate({"disease_category": "cosmetic"}) is False

    def test_missing_field_returns_false(self) -> None:
        """Missing disease_category defaults to empty string → not covered."""
        p = DiagnosisCoverageCheck()
        assert p.evaluate({}) is False

    def test_custom_categories(self) -> None:
        p = DiagnosisCoverageCheck(categories=frozenset({"oncology"}))
        assert p.evaluate({"disease_category": "oncology"}) is True
        assert p.evaluate({"disease_category": "respiratory"}) is False

    def test_required_keys(self) -> None:
        assert DiagnosisCoverageCheck().required_keys() == frozenset(
            {"disease_category"}
        )


# ------------------------------------------------------------------ #
#  FraudIndicatorCheck                                                  #
# ------------------------------------------------------------------ #


class TestFraudIndicatorCheck:
    def test_no_fraud_flag_returns_true(self) -> None:
        p = FraudIndicatorCheck()
        assert p.evaluate({}) is True
        assert p.evaluate({"fraud_flag": False}) is True

    def test_fraud_flag_set_returns_false(self) -> None:
        p = FraudIndicatorCheck()
        assert p.evaluate({"fraud_flag": True}) is False

    def test_required_keys(self) -> None:
        assert FraudIndicatorCheck().required_keys() == frozenset({"fraud_flag"})


# ------------------------------------------------------------------ #
#  Factory: get_predicate()                                            #
# ------------------------------------------------------------------ #


class TestGetPredicate:
    def test_known_statements_resolve(self) -> None:
        for stmt in registered_statements():
            predicate = get_predicate(stmt)
            assert predicate is not None

    def test_unknown_statement_raises(self) -> None:
        with pytest.raises(UnknownStatementError) as exc_info:
            get_predicate("does_not_exist")
        assert exc_info.value.statement == "does_not_exist"

    def test_all_expected_statements_present(self) -> None:
        required = {
            "eligible_for_claim",
            "insurance_active",
            "age_minimum_18",
            "diagnosis_in_coverage",
            "fraud_indicator_absent",
        }
        assert required.issubset(registered_statements())
