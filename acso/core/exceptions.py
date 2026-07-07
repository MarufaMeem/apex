"""
ACSO v2 — Centralised exception hierarchy.

All custom exceptions are defined here to prevent circular imports
that arise when exceptions are defined in the modules that raise them.
Every acso.* module imports exceptions from this module only.
"""

from typing import Any


class ACSORootError(Exception):
    """Base class for all ACSO-specific exceptions."""


# ------------------------------------------------------------------ #
#  Configuration errors                                                #
# ------------------------------------------------------------------ #


class ConfigurationError(ACSORootError):
    """YAML parse or validation failure."""


class PolicyNotFound(ConfigurationError):
    """No policy file exists for the requested domain."""

    def __init__(self, domain: str) -> None:
        self.domain = domain
        super().__init__(f"No policy found for domain: {domain!r}")


class PolicyParseError(ConfigurationError):
    """YAML content is malformed or structurally invalid."""

    def __init__(self, path: str, cause: Exception) -> None:
        self.path = path
        self.cause = cause
        super().__init__(f"Failed to parse policy at {path!r}: {cause}")


class PolicyHierarchyViolation(ConfigurationError):
    """A child policy attempts to widen a threshold set by its parent."""

    def __init__(
        self,
        child_name: str,
        parent_name: str,
        field: str,
        child_value: Any,
        parent_value: Any,
    ) -> None:
        self.child_name = child_name
        self.parent_name = parent_name
        self.field = field
        self.child_value = child_value
        self.parent_value = parent_value
        super().__init__(
            f"Policy hierarchy violation: {child_name!r} widens {field!r} "
            f"from parent {parent_name!r} "
            f"(child={child_value!r}, parent={parent_value!r})"
        )


# ------------------------------------------------------------------ #
#  ZKP / predicate errors                                              #
# ------------------------------------------------------------------ #


class UnknownStatementError(ACSORootError):
    """A ZKP statement name is not registered in the predicate registry."""

    def __init__(self, statement: str) -> None:
        self.statement = statement
        super().__init__(f"Unknown ZKP statement: {statement!r}")


class UnknownTaskError(ACSORootError):
    """A task name is not present in any mapper or disclosure schema."""

    def __init__(self, task: str) -> None:
        self.task = task
        super().__init__(f"Unknown task: {task!r}")


class InsufficientDataError(ACSORootError):
    """Working data is missing keys required by a predicate."""

    def __init__(self, required_keys: frozenset[str]) -> None:
        self.required_keys = required_keys
        super().__init__(
            f"Working data is missing required keys: {sorted(required_keys)}"
        )


# ------------------------------------------------------------------ #
#  Transport / replay errors                                           #
# ------------------------------------------------------------------ #


class ReplayDetected(ACSORootError):
    """A nonce was submitted more than once."""

    def __init__(self, nonce: str) -> None:
        self.nonce = nonce
        super().__init__(f"Replay detected: nonce {nonce!r} already consumed")


class MessageExpired(ACSORootError):
    """Message timestamp is outside the permitted clock-skew window."""

    def __init__(self, nonce: str, timestamp_iso: str) -> None:
        self.nonce = nonce
        self.timestamp_iso = timestamp_iso
        super().__init__(
            f"Message expired: nonce {nonce!r}, timestamp {timestamp_iso!r}"
        )


class InvalidNonceError(ACSORootError):
    """A message nonce is malformed or fails format validation."""

    def __init__(self, nonce: str, reason: str = "") -> None:
        self.nonce = nonce
        self.reason = reason
        detail = f": {reason}" if reason else ""
        super().__init__(f"Invalid nonce {nonce!r}{detail}")


class IntegrityCheckFailed(ACSORootError):
    """HMAC verification of an ACSOMessage failed."""

    def __init__(self, reason: str = "") -> None:
        self.reason = reason
        super().__init__(f"Integrity check failed: {reason}" if reason else "Integrity check failed")


# ------------------------------------------------------------------ #
#  Privacy / budget errors                                             #
# ------------------------------------------------------------------ #


class BudgetExhausted(ACSORootError):
    """A DP privacy budget deduction would exceed the per-subject ceiling."""

    def __init__(
        self, subject_id: str, consumed: float, ceiling: float
    ) -> None:
        self.subject_id = subject_id
        self.consumed = consumed
        self.ceiling = ceiling
        super().__init__(
            f"Privacy budget exhausted for subject {subject_id!r}: "
            f"consumed={consumed:.4f}, ceiling={ceiling:.4f}"
        )


# ------------------------------------------------------------------ #
#  Audit errors                                                        #
# ------------------------------------------------------------------ #


class ChainIntegrityError(ACSORootError):
    """The audit event hash chain has been tampered with."""

    def __init__(self, event_index: int, expected: str, actual: str) -> None:
        self.event_index = event_index
        self.expected = expected
        self.actual = actual
        super().__init__(
            f"Audit chain broken at event index {event_index}: "
            f"expected {expected[:16]}..., got {actual[:16]}..."
        )


# ------------------------------------------------------------------ #
#  Orchestration errors                                                #
# ------------------------------------------------------------------ #


class PipelineAborted(ACSORootError):
    """The orchestration pipeline rejected a request before processing."""

    def __init__(self, reason: str, transaction_id: str) -> None:
        self.reason = reason
        self.transaction_id = transaction_id
        super().__init__(
            f"Pipeline aborted [{transaction_id}]: {reason}"
        )


class AgentNotRegistered(ACSORootError):
    """Trust lookup was attempted for an agent with no registration record."""

    def __init__(self, agent_id: str) -> None:
        self.agent_id = agent_id
        super().__init__(f"Agent not registered: {agent_id!r}")
