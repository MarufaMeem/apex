"""Credential management service."""

from __future__ import annotations

from app.core.logging import get_logger
from app.models.credential import Credential, CredentialCreate, CredentialStatus, CredentialSummary
from app.storage.repository import get_repository

_log = get_logger("services.credential")


class CredentialService:
    def create(self, payload: CredentialCreate) -> Credential:
        from datetime import datetime, timezone
        credential = Credential(
            **payload.model_dump(),
            issued_at=datetime.now(timezone.utc).isoformat(),
        )
        get_repository().credentials.save(credential)
        _log.info("Credential created: %s (%s)", credential.id, credential.type.value)
        return credential

    def get(self, credential_id: str) -> Credential:
        return get_repository().credentials.get_or_raise(credential_id, "Credential")

    def list_for_subject(self, subject_id: str) -> list[CredentialSummary]:
        credentials = get_repository().credentials.filter(subject_id=subject_id)
        return [
            CredentialSummary(
                id=c.id,
                type=c.type,
                issuer_id=c.issuer_id,
                subject_id=c.subject_id,
                status=c.status,
                attribute_count=len(c.attributes),
                issued_at=c.issued_at,
            )
            for c in credentials
        ]

    def list_all_summaries(self) -> list[CredentialSummary]:
        return [
            CredentialSummary(
                id=c.id,
                type=c.type,
                issuer_id=c.issuer_id,
                subject_id=c.subject_id,
                status=c.status,
                attribute_count=len(c.attributes),
                issued_at=c.issued_at,
            )
            for c in get_repository().credentials.list_all()
        ]

    def revoke(self, credential_id: str) -> Credential:
        from datetime import datetime, timezone
        cred = self.get(credential_id)
        revoked = cred.model_copy(update={
            "status": CredentialStatus.REVOKED,
            "updated_at": datetime.now(timezone.utc),
        })
        get_repository().credentials.save(revoked)
        _log.info("Credential revoked: %s", credential_id)
        return revoked
