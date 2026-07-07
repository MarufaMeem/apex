"""
ACSO-A2A  |  Strategy Selector
Maps risk level + domain → cryptographic protection strategy.
"""

from orchestration.risk_analyzer import RiskLevel, RiskReport


# ------------------------------------------------------------------ #
#  Security Strategy Constants                                         #
# ------------------------------------------------------------------ #

class SecurityStrategy:
    ZKP                  = "ZKP"
    SELECTIVE_DISCLOSURE = "SELECTIVE_DISCLOSURE"
    DIFFERENTIAL_PRIVACY = "DIFFERENTIAL_PRIVACY"
    PLAIN                = "PLAIN"


# ------------------------------------------------------------------ #
#  Decision Table                                                      #
# ------------------------------------------------------------------ #
#
#  Primary axis = risk level
#  Secondary axis = domain (used to disambiguate MEDIUM)
#
STRATEGY_TABLE: dict[str, dict[str, str]] = {
    RiskLevel.HIGH: {
        "medical":   SecurityStrategy.ZKP,
        "financial": SecurityStrategy.ZKP,
        "legal":     SecurityStrategy.ZKP,
        "generic":   SecurityStrategy.ZKP,
        "_default":  SecurityStrategy.ZKP,
    },
    RiskLevel.MEDIUM: {
        "medical":   SecurityStrategy.SELECTIVE_DISCLOSURE,
        "financial": SecurityStrategy.SELECTIVE_DISCLOSURE,
        "legal":     SecurityStrategy.SELECTIVE_DISCLOSURE,
        "generic":   SecurityStrategy.DIFFERENTIAL_PRIVACY,
        "_default":  SecurityStrategy.SELECTIVE_DISCLOSURE,
    },
    RiskLevel.LOW: {
        "medical":   SecurityStrategy.DIFFERENTIAL_PRIVACY,
        "financial": SecurityStrategy.DIFFERENTIAL_PRIVACY,
        "legal":     SecurityStrategy.DIFFERENTIAL_PRIVACY,
        "generic":   SecurityStrategy.PLAIN,
        "_default":  SecurityStrategy.DIFFERENTIAL_PRIVACY,
    },
}


# ------------------------------------------------------------------ #
#  Selector                                                            #
# ------------------------------------------------------------------ #

def select_strategy(report: RiskReport) -> str:
    """Return the SecurityStrategy string for a given RiskReport."""
    domain_table = STRATEGY_TABLE.get(report.level, {})
    strategy = domain_table.get(report.domain, domain_table.get("_default", SecurityStrategy.ZKP))

    print(f"[STRATEGY SELECTOR] Risk={report.level}  Domain={report.domain}")
    print(f"[STRATEGY SELECTOR] → Strategy selected: {strategy}")

    return strategy


def strategy_rationale(strategy: str, report: RiskReport) -> str:
    rationale_map = {
        SecurityStrategy.ZKP: (
            f"Risk score {report.final_score} (HIGH) in '{report.domain}' domain. "
            "ZKP proves claim truthfulness without exposing raw data."
        ),
        SecurityStrategy.SELECTIVE_DISCLOSURE: (
            f"Risk score {report.final_score} (MEDIUM) in '{report.domain}' domain. "
            "Selective Disclosure shares only task-relevant attributes."
        ),
        SecurityStrategy.DIFFERENTIAL_PRIVACY: (
            f"Risk score {report.final_score} (LOW) in '{report.domain}' domain. "
            "DP noise masks exact values while preserving aggregate utility."
        ),
        SecurityStrategy.PLAIN: (
            f"Risk score {report.final_score} (LOW, generic). "
            "Sanitised plain sharing acceptable."
        ),
    }
    return rationale_map.get(strategy, "Unknown strategy.")
