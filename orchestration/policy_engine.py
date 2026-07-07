"""
ACSO-A2A  |  Policy Engine
Enforces organisational data-sharing policies before and after
the cryptographic strategy is applied.
"""

from dataclasses import dataclass, field
from typing import Optional


# ------------------------------------------------------------------ #
#  Policy Definitions                                                  #
# ------------------------------------------------------------------ #

@dataclass
class Policy:
    name: str
    description: str
    applies_to_domains: list[str]
    forbidden_attributes: list[str] = field(default_factory=list)
    requires_consent: bool = False
    max_risk_allowed: int = 100          # 0-100; reject request if score exceeds this
    audit_log_required: bool = True


# Default enterprise policy set
DEFAULT_POLICIES: list[Policy] = [
    Policy(
        name="HIPAA-Basic",
        description="Minimum HIPAA safeguards for medical data exchange",
        applies_to_domains=["medical"],
        forbidden_attributes=["ssn", "name", "identity", "address", "dob"],
        requires_consent=True,
        max_risk_allowed=100,
        audit_log_required=True,
    ),
    Policy(
        name="PCI-DSS-Light",
        description="Light PCI-DSS controls for financial data exchange",
        applies_to_domains=["financial"],
        forbidden_attributes=["card_number", "cvv", "bank_account"],
        requires_consent=False,
        max_risk_allowed=90,
        audit_log_required=True,
    ),
    Policy(
        name="Legal-Hold",
        description="Strict controls on legal documents",
        applies_to_domains=["legal"],
        forbidden_attributes=["client_identity", "privileged_communication"],
        requires_consent=True,
        max_risk_allowed=80,
        audit_log_required=True,
    ),
    Policy(
        name="Generic-Open",
        description="Minimal controls for non-sensitive generic queries",
        applies_to_domains=["generic"],
        forbidden_attributes=[],
        requires_consent=False,
        max_risk_allowed=100,
        audit_log_required=False,
    ),
]


# ------------------------------------------------------------------ #
#  Policy Evaluation Result                                            #
# ------------------------------------------------------------------ #

@dataclass
class PolicyDecision:
    allowed: bool
    matched_policies: list[str]
    enforced_redactions: list[str]
    consent_required: bool
    audit_required: bool
    reason: str


# ------------------------------------------------------------------ #
#  Policy Engine                                                       #
# ------------------------------------------------------------------ #

class PolicyEngine:

    def __init__(self, policies: Optional[list[Policy]] = None):
        self._policies = policies or DEFAULT_POLICIES
        self._audit_trail: list[dict] = []

    def evaluate(
        self,
        domain: str,
        risk_score: int,
        requested_attributes: list[str],
        context: Optional[dict] = None,
    ) -> PolicyDecision:
        """
        Check all applicable policies and return a PolicyDecision.
        """
        matched   = []
        redacted  = set()
        consent   = False
        audit     = False
        blocked   = False
        reasons   = []

        for policy in self._policies:
            if domain not in policy.applies_to_domains:
                continue

            matched.append(policy.name)
            print(f"  [POLICY] Applying '{policy.name}': {policy.description}")

            # Risk ceiling check
            if risk_score > policy.max_risk_allowed:
                blocked = True
                reasons.append(
                    f"Policy '{policy.name}' max_risk={policy.max_risk_allowed} "
                    f"< actual={risk_score}"
                )

            # Attribute redaction
            for attr in requested_attributes:
                if attr in policy.forbidden_attributes:
                    redacted.add(attr)
                    print(f"    [POLICY] Attribute '{attr}' FORBIDDEN by '{policy.name}'")

            if policy.requires_consent:
                consent = True
            if policy.audit_log_required:
                audit = True

        if not matched:
            # No policy applies — use permissive defaults
            reasons.append("No domain policy found; permissive default applied")

        decision = PolicyDecision(
            allowed=not blocked,
            matched_policies=matched,
            enforced_redactions=list(redacted),
            consent_required=consent,
            audit_required=audit,
            reason=" | ".join(reasons) if reasons else "All policies satisfied",
        )

        # Audit trail
        entry = {
            "domain": domain,
            "risk_score": risk_score,
            "decision": "ALLOW" if decision.allowed else "BLOCK",
            "policies": matched,
            "redacted": list(redacted),
        }
        self._audit_trail.append(entry)

        return decision

    def get_audit_trail(self) -> list[dict]:
        return list(self._audit_trail)
