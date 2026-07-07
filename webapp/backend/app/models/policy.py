"""Disclosure policy models."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import Field

from app.models.base import IdentifiedModel, ACSORootModel


class PolicyDomain(str, Enum):
    MEDICAL = "medical"
    FINANCIAL = "financial"
    LEGAL = "legal"
    GENERIC = "generic"
    INSURANCE = "generic_insurance"


class PolicyRegulation(str, Enum):
    HIPAA = "hipaa"
    GDPR = "gdpr"
    CCPA = "ccpa"
    NONE = "none"


class StrategyOverride(str, Enum):
    NONE = "none"
    FORCE_ZKP = "force_zkp"
    FORCE_SD = "force_sd"
    FORCE_DP = "force_dp"
    FORCE_PLAIN = "force_plain"
    BLOCK = "block"


class DisclosurePolicy(IdentifiedModel):
    """Policy governing what attributes may be disclosed under which conditions."""

    name: str
    domain: PolicyDomain
    regulation: PolicyRegulation = PolicyRegulation.NONE
    max_risk_allowed: int = 85
    forbidden_attributes: list[str] = Field(default_factory=list)
    disclosure_schema: dict[str, list[str]] = Field(default_factory=dict)
    requires_consent: bool = True
    audit_required: bool = True
    strategy_override: StrategyOverride = StrategyOverride.NONE
    strategy_override_source: Literal["admin", "config"] | None = None
    parent_policy_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    active: bool = True


class PolicyCreate(ACSORootModel):
    name: str
    domain: PolicyDomain
    regulation: PolicyRegulation = PolicyRegulation.NONE
    max_risk_allowed: int = 85
    forbidden_attributes: list[str] = Field(default_factory=list)
    disclosure_schema: dict[str, list[str]] = Field(default_factory=dict)
    requires_consent: bool = True
    strategy_override: StrategyOverride = StrategyOverride.NONE


class PolicyUpdate(ACSORootModel):
    """Partial update for user-created policies. All fields optional."""

    name: str | None = None
    domain: PolicyDomain | None = None
    regulation: PolicyRegulation | None = None
    max_risk_allowed: int | None = None
    forbidden_attributes: list[str] | None = None
    disclosure_schema: dict[str, list[str]] | None = None
    requires_consent: bool | None = None
    strategy_override: StrategyOverride | None = None
    active: bool | None = None


class PolicyEvaluationResult(ACSORootModel):
    """Result of evaluating a policy against a verification request."""

    policy_id: str
    policy_name: str
    allowed: bool
    recommended_mode: str
    blocked_reason: str | None = None
    attribute_restrictions: list[str] = Field(default_factory=list)
