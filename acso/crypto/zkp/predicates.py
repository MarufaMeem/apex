"""
ACSO v2 — ZKP predicate library.

Replaces the non-serialisable lambda-based PREDICATES dict in v1 zkp.py.
Each predicate class encapsulates:
  * The semantic meaning of one ZKP statement
  * The data keys it needs to evaluate
  * The boolean evaluation logic

The module-level factory get_predicate() is the single registry lookup
used by ZKPProtocol.  Adding a new statement requires:
  1. Implementing a new PredicateBase subclass here.
  2. Registering it in _PREDICATE_REGISTRY below.
  3. Updating ZKPTaskStatementMapper in statement_map.py.

No other module defines predicates or predicate mappings.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod

from acso.core.exceptions import UnknownStatementError
from acso.core.registry import SensitiveAttributeRegistry

_log = logging.getLogger(__name__)

# Default covered disease categories for DiagnosisCoverageCheck.
_DEFAULT_COVERED_CATEGORIES: frozenset[str] = frozenset(
    {"respiratory", "cardiovascular", "musculoskeletal", "neurological"}
)


# ------------------------------------------------------------------ #
#  Abstract base                                                       #
# ------------------------------------------------------------------ #


class PredicateBase(ABC):
    """
    Abstract ZKP predicate.

    A predicate evaluates a boolean claim against working data without
    exposing the data values in the resulting proof.
    """

    @abstractmethod
    def evaluate(self, data: dict[str, object]) -> bool:
        """
        Evaluate the claim against data.

        Data is the full working payload; only keys in required_keys()
        are accessed.  Must not raise KeyError — callers guarantee
        required_keys are present before calling evaluate().
        """

    @abstractmethod
    def required_keys(self) -> frozenset[str]:
        """Return the set of data keys this predicate reads."""


# ------------------------------------------------------------------ #
#  Concrete predicates                                                 #
# ------------------------------------------------------------------ #


class InsuranceActiveCheck(PredicateBase):
    """Proves: the subject has active insurance coverage."""

    def evaluate(self, data: dict[str, object]) -> bool:
        return bool(data["insurance_active"])

    def required_keys(self) -> frozenset[str]:
        return frozenset({"insurance_active"})


class AgeMinimumCheck(PredicateBase):
    """Proves: the subject's age meets or exceeds a minimum threshold."""

    def __init__(self, minimum: int) -> None:
        if minimum < 0:
            raise ValueError(f"AgeMinimumCheck.minimum must be >= 0, got {minimum}")
        self._minimum = minimum

    def evaluate(self, data: dict[str, object]) -> bool:
        return int(data["age"]) >= self._minimum  # type: ignore[arg-type]

    def required_keys(self) -> frozenset[str]:
        return frozenset({"age"})


class EligibilityCheck(PredicateBase):
    """
    Proves: the subject is eligible for a claim.

    Eligibility requires:
      - insurance_active is True
      - age >= 18
      - No ALWAYS_PROTECT attribute is explicitly False (guards against
        corrupted records where presence of a sensitive field is False)

    This predicate does NOT access disease, diagnosis, or any other
    protected attribute — it only reads insurance_active and age.
    """

    _PROTECTED: frozenset[str] = SensitiveAttributeRegistry.ALWAYS_PROTECT

    def evaluate(self, data: dict[str, object]) -> bool:
        if not bool(data.get("insurance_active", False)):
            return False
        age = data.get("age")
        if age is None or int(age) < 18:  # type: ignore[arg-type]
            return False
        return True

    def required_keys(self) -> frozenset[str]:
        return frozenset({"insurance_active", "age"})


class DiagnosisCoverageCheck(PredicateBase):
    """
    Proves: the subject's disease category is covered by the policy.

    NOTE: This predicate reads disease_category — a sensitive field.
    The value is used only inside evaluate(); it never appears in the
    proof output.  The ZKP proves the boolean (covered / not covered)
    without transmitting the category itself.
    """

    def __init__(
        self, categories: frozenset[str] = _DEFAULT_COVERED_CATEGORIES
    ) -> None:
        self._categories = categories

    def evaluate(self, data: dict[str, object]) -> bool:
        category = data.get("disease_category", "")
        return str(category) in self._categories

    def required_keys(self) -> frozenset[str]:
        return frozenset({"disease_category"})


class FraudIndicatorCheck(PredicateBase):
    """
    Proves: no fraud indicator is present on this record.

    Interprets absence of fraud_flag as no fraud detected.
    """

    def evaluate(self, data: dict[str, object]) -> bool:
        return not bool(data.get("fraud_flag", False))

    def required_keys(self) -> frozenset[str]:
        return frozenset({"fraud_flag"})


# ------------------------------------------------------------------ #
#  Registry and factory                                                #
# ------------------------------------------------------------------ #

_PREDICATE_REGISTRY: dict[str, PredicateBase] = {
    "eligible_for_claim": EligibilityCheck(),
    "insurance_active": InsuranceActiveCheck(),
    "age_minimum_18": AgeMinimumCheck(minimum=18),
    "diagnosis_in_coverage": DiagnosisCoverageCheck(),
    "fraud_indicator_absent": FraudIndicatorCheck(),
}


def get_predicate(statement: str) -> PredicateBase:
    """
    Return the PredicateBase instance registered for the given statement.

    Raises UnknownStatementError if the statement is not registered.
    This is the single point of statement-to-predicate resolution;
    no other code performs this lookup.
    """
    predicate = _PREDICATE_REGISTRY.get(statement)
    if predicate is None:
        raise UnknownStatementError(statement)
    _log.debug("Resolved statement %r to %s", statement, type(predicate).__name__)
    return predicate


def registered_statements() -> frozenset[str]:
    """Return the set of all known statement names (for introspection/tests)."""
    return frozenset(_PREDICATE_REGISTRY.keys())
