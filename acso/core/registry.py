"""
ACSO v2 — Sensitive attribute registry.

Single canonical source of truth for all sensitive attribute sets.
Replaces four inconsistent inline definitions scattered across v1.

No module may define its own sensitive-attribute set. All sensitivity
decisions must reference this registry.
"""


class SensitiveAttributeRegistry:
    """
    Class-level frozenset constants only — not meant to be instantiated.

    Hierarchy:
        ALWAYS_PROTECT ⊆ SENSITIVE_FOR_RISK
        FINANCIAL_IDENTIFIERS  (partially overlaps with ALWAYS_PROTECT)
    """

    # Attributes that must NEVER appear in any outbound payload regardless
    # of strategy, task, or domain policy.  A single schema edit cannot
    # accidentally expose these — they are caught at the registry level.
    ALWAYS_PROTECT: frozenset[str] = frozenset(
        {
            "disease",
            "diagnosis",
            "raw_diagnosis",
            "ssn",
            "name",
            "identity",
            "address",
            "dob",
        }
    )

    # Superset of ALWAYS_PROTECT.  Presence of any of these keys in a
    # request payload raises the computed risk score.
    SENSITIVE_FOR_RISK: frozenset[str] = ALWAYS_PROTECT | frozenset(
        {
            "insurance_active",
            "policy_number",
            "treatment_active",
            "disease_category",
        }
    )

    # Financial identifiers: always REDACT in DP mode and forbidden in
    # most domain disclosure schemas.
    FINANCIAL_IDENTIFIERS: frozenset[str] = frozenset(
        {
            "policy_number",
            "account_number",
            "credit_score",
            "transaction_history",
        }
    )

    def __init_subclass__(cls, **kwargs: object) -> None:
        raise TypeError("SensitiveAttributeRegistry must not be subclassed.")
