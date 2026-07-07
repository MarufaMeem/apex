"""
ACSO v2 — ZKP task-to-statement mapper.

Eliminates BLOCKER 07 for the ZKP path: agents no longer supply the
list of ZKP statements to prove.  The orchestration pipeline calls
ZKPTaskStatementMapper.statements_for(task) to obtain the authoritative
list of statements for a given task name.

Changing a task's statement list requires modifying _MAP in this file
under code review.  There is no runtime override mechanism.
"""

from __future__ import annotations

import logging

from acso.core.exceptions import UnknownTaskError

_log = logging.getLogger(__name__)


class ZKPTaskStatementMapper:
    """
    Internal compile-time mapping: task name → required ZKP statements.

    Class-level constant; not meant to be instantiated.
    All statement names in _MAP must exist in predicates._PREDICATE_REGISTRY.
    """

    _MAP: dict[str, list[str]] = {
        "eligibility_check": [
            "eligible_for_claim",
            "insurance_active",
        ],
        "claim_verification": [
            "insurance_active",
        ],
        "treatment_authorisation": [
            "insurance_active",
            "diagnosis_in_coverage",
        ],
        "fraud_investigation": [
            "fraud_indicator_absent",
            "insurance_active",
        ],
    }

    @classmethod
    def statements_for(cls, task: str) -> list[str]:
        """
        Return the ordered list of ZKP statements required for task.

        The returned list is a copy; callers must not mutate it.

        Raises UnknownTaskError if task is not in the map.
        """
        statements = cls._MAP.get(task)
        if statements is None:
            raise UnknownTaskError(task)
        _log.debug("Mapped task %r to ZKP statements: %s", task, statements)
        return list(statements)

    @classmethod
    def known_tasks(cls) -> frozenset[str]:
        """Return the set of tasks that have ZKP statement mappings."""
        return frozenset(cls._MAP.keys())
