"""
ACSO v2 — Selective Disclosure subsystem.

Public API
----------
The following names are the stable public interface:

    from acso.crypto.selective_disclosure import (
        SelectiveDisclosureEngine,
        SimpleDomainPolicy,
        SDVerifier,
        SDVerificationResult,
        OpeningProof,
        SDPresentation,
        compute_commitment,
        generate_salt,
    )

Internal modules (commitment.py) should be imported via the package name.

Resolves BLOCKER 02: replaces the v1 ``crypto/selective_disclosure.py``
which hardcoded ``"verifiable": True`` and never transmitted salts.
"""

from acso.crypto.selective_disclosure.commitment import (
    compute_commitment,
    generate_salt,
)
from acso.crypto.selective_disclosure.engine import (
    SelectiveDisclosureEngine,
    SimpleDomainPolicy,
)
from acso.crypto.selective_disclosure.types import (
    OpeningProof,
    SDPresentation,
)
from acso.crypto.selective_disclosure.verifier import (
    SDVerificationResult,
    SDVerifier,
)

__all__ = [
    "SelectiveDisclosureEngine",
    "SimpleDomainPolicy",
    "SDVerifier",
    "SDVerificationResult",
    "OpeningProof",
    "SDPresentation",
    "compute_commitment",
    "generate_salt",
]
