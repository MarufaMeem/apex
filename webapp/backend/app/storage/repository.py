"""In-memory repository for development/testing.

Provides a generic typed key-value store with list operations.
Future backends (SQLite, PostgreSQL) implement the same interface.
"""

from __future__ import annotations

from typing import Generic, TypeVar

from app.models.base import IdentifiedModel

T = TypeVar("T", bound=IdentifiedModel)


class InMemoryRepository(Generic[T]):
    """Simple in-memory store backed by a dict keyed on model.id.

    Thread safety: not thread-safe in this prototype. Use a real DB in production.
    """

    def __init__(self) -> None:
        self._store: dict[str, T] = {}

    def save(self, entity: T) -> T:
        self._store[entity.id] = entity
        return entity

    def get(self, entity_id: str) -> T | None:
        return self._store.get(entity_id)

    def get_or_raise(self, entity_id: str, resource_name: str = "Entity") -> T:
        from app.core.exceptions import NotFoundError
        entity = self._store.get(entity_id)
        if entity is None:
            raise NotFoundError(resource_name, entity_id)
        return entity

    def list_all(self) -> list[T]:
        return list(self._store.values())

    def delete(self, entity_id: str) -> bool:
        return self._store.pop(entity_id, None) is not None

    def count(self) -> int:
        return len(self._store)

    def filter(self, **kwargs: object) -> list[T]:
        results = []
        for entity in self._store.values():
            if all(getattr(entity, k, None) == v for k, v in kwargs.items()):
                results.append(entity)
        return results


class RepositoryRegistry:
    """Singleton registry of all in-memory repositories."""

    from app.models.user import User
    from app.models.credential import Credential, Identity
    from app.models.verification import VerificationRequest, VerificationResult
    from app.models.policy import DisclosurePolicy
    from app.models.trust import TrustScore
    from app.models.privacy import PrivacyBudget, BudgetEntry
    from app.models.audit import AuditEvent

    users: InMemoryRepository
    credentials: InMemoryRepository
    identities: InMemoryRepository
    verification_requests: InMemoryRepository
    verification_results: InMemoryRepository
    policies: InMemoryRepository
    trust_scores: InMemoryRepository
    privacy_budgets: InMemoryRepository
    budget_entries: InMemoryRepository
    audit_events: InMemoryRepository

    def __init__(self) -> None:
        self.users = InMemoryRepository()
        self.credentials = InMemoryRepository()
        self.identities = InMemoryRepository()
        self.verification_requests = InMemoryRepository()
        self.verification_results = InMemoryRepository()
        self.policies = InMemoryRepository()
        self.trust_scores = InMemoryRepository()
        self.privacy_budgets = InMemoryRepository()
        self.budget_entries = InMemoryRepository()
        self.audit_events = InMemoryRepository()


_registry: RepositoryRegistry | None = None


def get_repository() -> RepositoryRegistry:
    global _registry
    if _registry is None:
        _registry = RepositoryRegistry()
    return _registry
