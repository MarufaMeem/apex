"""Credential and identity models."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import Field

from app.models.base import IdentifiedModel, ACSORootModel


class CredentialType(str, Enum):
    VERIFIABLE_CREDENTIAL = "VerifiableCredential"
    IDENTITY_DOCUMENT = "IdentityDocument"
    INSURANCE_POLICY = "InsurancePolicy"
    MEDICAL_RECORD = "MedicalRecord"
    PROFESSIONAL_LICENSE = "ProfessionalLicense"


class CredentialStatus(str, Enum):
    ACTIVE = "active"
    REVOKED = "revoked"
    EXPIRED = "expired"
    SUSPENDED = "suspended"


class Credential(IdentifiedModel):
    """A verifiable credential held by a subject."""

    type: CredentialType
    issuer_id: str
    subject_id: str
    attributes: dict[str, Any] = Field(default_factory=dict)
    status: CredentialStatus = CredentialStatus.ACTIVE
    issued_at: str = ""
    expires_at: str | None = None
    proof: dict[str, Any] | None = None


class CredentialCreate(ACSORootModel):
    type: CredentialType
    issuer_id: str
    subject_id: str
    attributes: dict[str, Any]
    expires_at: str | None = None


class CredentialSummary(ACSORootModel):
    """Safe credential summary — no raw attribute values."""

    id: str
    type: CredentialType
    issuer_id: str
    subject_id: str
    status: CredentialStatus
    attribute_count: int
    issued_at: str


class Identity(IdentifiedModel):
    """Subject identity registered in the system."""

    agent_id: str
    display_name: str
    agent_type: str = "human"
    credential_ids: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
