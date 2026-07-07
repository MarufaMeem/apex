"""Abstract interfaces for the ZKP subsystem.

Concrete implementation lives in acso/crypto/zkp/.
These interfaces define the contract the API layer depends on.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class ZKPProverInterface(ABC):
    """Interface for generating ZKP proofs.

    Implemented by: acso.crypto.zkp.protocol.ZKPProtocol
    """

    @abstractmethod
    def prove(
        self,
        statement: str,
        working_data: dict[str, Any],
        nonce: str,
    ) -> dict[str, Any]:
        """Generate a proof for the given statement.

        Returns a dict suitable for serialisation into ACSOMessage.proof.
        """

    @abstractmethod
    def get_verification_key(self) -> bytes:
        """Return the HKDF-derived signing key for verifier initialisation."""


class ZKPVerifierInterface(ABC):
    """Interface for verifying ZKP proofs.

    Implemented by: acso.crypto.zkp.verifier.ZKPVerifier
    """

    @abstractmethod
    def verify(self, proof: dict[str, Any]) -> dict[str, Any]:
        """Verify a serialised proof dict.

        Returns a dict with keys: valid (bool), reason (str | None).
        Raises ReplayDetected on nonce reuse.
        """


class ZKPStatementMapInterface(ABC):
    """Interface for task → statement resolution."""

    @abstractmethod
    def statements_for(self, task: str) -> list[str]:
        """Return the list of ZKP statements required for a task."""


class ZKPServiceStub(ZKPProverInterface, ZKPVerifierInterface, ZKPStatementMapInterface):
    """Stub implementation used until acso/crypto/zkp/ is wired to the API.

    All methods raise NotImplementedYetError.
    """

    def prove(self, statement: str, working_data: dict[str, Any], nonce: str) -> dict[str, Any]:
        from app.core.exceptions import NotImplementedYetError
        raise NotImplementedYetError("ZKP proof generation")

    def verify(self, proof: dict[str, Any]) -> dict[str, Any]:
        from app.core.exceptions import NotImplementedYetError
        raise NotImplementedYetError("ZKP proof verification")

    def statements_for(self, task: str) -> list[str]:
        from app.core.exceptions import NotImplementedYetError
        raise NotImplementedYetError("ZKP statement resolution")
