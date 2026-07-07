"""
ACSO-A2A  |  Risk Analyzer
Scores a request based on task type, data sensitivity, and requester context.
"""

from dataclasses import dataclass
from typing import Optional




class RiskLevel:
    HIGH   = "HIGH"
    MEDIUM = "MEDIUM"
    LOW    = "LOW"



TASK_DOMAIN_MAP: dict[str, str] = {
    # task keyword → domain
    "eligibility_check":        "medical",
    "claim_verification":       "financial",
    "treatment_authorisation":  "medical",
    "risk_assessment":          "medical",
    "policy_lookup":            "financial",
    "legal_review":             "legal",
    "generic_query":            "generic",
    "fraud_check":              "financial",
}

DOMAIN_BASE_RISK: dict[str, int] = {
    "medical":   70,
    "financial": 55,
    "legal":     65,
    "generic":   20,
}

SENSITIVE_ATTRIBUTES = {
    "disease", "diagnosis", "ssn", "identity",
    "name", "address", "dob", "raw_diagnosis",
}




@dataclass
class RiskReport:
    domain: str
    base_score: int
    attribute_penalty: int
    external_requester_penalty: int
    final_score: int
    level: str
    factors: list


def classify_task(task: str) -> str:
    for keyword, domain in TASK_DOMAIN_MAP.items():
        if keyword in task.lower():
            return domain
    return "generic"


def analyze_risk(
    task: str,
    data_attributes: Optional[list] = None,
    requester_trusted: bool = True,
    sensitivity_hint: Optional[str] = None,
) -> RiskReport:
    """
    Compute risk score (0–100) and classify as HIGH / MEDIUM / LOW.

    Score breakdowns
    ----------------
    base_score              = domain baseline
    attribute_penalty       = +10 per sensitive attribute found
    external_requester_penalty = +15 if requester is untrusted/external
    sensitivity_hint        = "high" adds +20, "low" subtracts -10

    Thresholds: HIGH ≥ 70 | MEDIUM ≥ 40 | LOW < 40
    """
    domain     = classify_task(task)
    base_score = DOMAIN_BASE_RISK.get(domain, 20)
    factors    = [f"domain='{domain}' base_score={base_score}"]

    # Attribute sensitivity
    attr_penalty = 0
    if data_attributes:
        sensitive_found = [a for a in data_attributes if a in SENSITIVE_ATTRIBUTES]
        attr_penalty = len(sensitive_found) * 10
        if sensitive_found:
            factors.append(f"sensitive_attrs={sensitive_found} penalty=+{attr_penalty}")

    # Requester trust
    ext_penalty = 0
    if not requester_trusted:
        ext_penalty = 15
        factors.append(f"untrusted_requester penalty=+{ext_penalty}")

    # Sensitivity hint override
    hint_delta = 0
    if sensitivity_hint == "high":
        hint_delta = 20
        factors.append(f"sensitivity_hint=high delta=+{hint_delta}")
    elif sensitivity_hint == "low":
        hint_delta = -10
        factors.append(f"sensitivity_hint=low delta={hint_delta}")

    final = min(100, max(0, base_score + attr_penalty + ext_penalty + hint_delta))

    if final >= 70:
        level = RiskLevel.HIGH
    elif final >= 40:
        level = RiskLevel.MEDIUM
    else:
        level = RiskLevel.LOW

    factors.append(f"final_score={final} → {level}")

    return RiskReport(
        domain=domain,
        base_score=base_score,
        attribute_penalty=attr_penalty,
        external_requester_penalty=ext_penalty,
        final_score=final,
        level=level,
        factors=factors,
    )
