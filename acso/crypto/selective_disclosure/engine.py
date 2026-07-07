"""
ACSO v2 — Selective Disclosure Engine.

Resolves BLOCKER 02 (engine side): replaces the v1 SD implementation,
which hardcoded ``"verifiable": True`` and never transmitted salts.

Design
------
The engine takes a full credential dict and produces an SDPresentation
containing:
    - Only the attributes permitted by the domain policy and task schema
    - A fresh per-attribute OpeningProof (salt + SHA-256 commitment)
    - The list of redacted keys and the reason each was excluded
    - No values for redacted attributes — not even hashed forms

Three-layer attribute filtering (applied in priority order):
    1. SensitiveAttributeRegistry.ALWAYS_PROTECT — never disclosed regardless
       of policy or task.  These are structural constraints.
    2. SimpleDomainPolicy.forbidden_attributes — policy-level prohibition.
    3. SimpleDomainPolicy.disclosure_schema[task] — if the task has a schema,
       only schema-listed keys are permitted; all others are redacted.
       If the task has no schema entry, all non-prohibited attributes are
       eligible for disclosure (except ALWAYS_PROTECT, which is already
       filtered in step 1).

SimpleDomainPolicy is a temporary shim that will be replaced by
acso/orchestration/policy_loader.py in Phase 3.  The interface is kept
minimal so the replacement is obvious.

Salt / commitment
-----------------
For each disclosed attribute:
    salt       = generate_salt()     # 32 hex chars from secrets.token_hex(16)
    commitment = compute_commitment(salt, key, value)

Both are stored in the OpeningProof alongside the attribute key.  The
verifier reconstructs the commitment from the transmitted value and salt;
any tampering causes the SHA-256 to diverge.
"""

from __future__ import annotations

import logging
import time
import uuid
from dataclasses import dataclass, field as dc_field
from typing import Any

from acso.core.registry import SensitiveAttributeRegistry
from acso.crypto.selective_disclosure.commitment import (
    compute_commitment,
    generate_salt,
)
from acso.crypto.selective_disclosure.types import OpeningProof, SDPresentation

_log = logging.getLogger(__name__)

# Reason strings stored in SDPresentation.redaction_reasons
_REASON_ALWAYS_PROTECTED: str = "ALWAYS_PROTECTED"
_REASON_POLICY_FORBIDDEN: str = "POLICY_FORBIDDEN"
_REASON_NOT_IN_SCHEMA: str = "NOT_IN_SCHEMA"


# ------------------------------------------------------------------ #
#  Temporary domain policy shim                                        #
# ------------------------------------------------------------------ #


@dataclass(frozen=True)
class SimpleDomainPolicy:
    """
    Minimal domain policy for the SD engine.

    This is a temporary shim until acso/orchestration/policy_loader.py is
    written in Phase 3.  The engine depends only on this interface, so
    replacing it with a YAML-backed loader requires no changes to engine.py.

    Attributes
    ----------
    forbidden_attributes : frozenset[str]
        Attribute keys that this policy forbids from being disclosed,
        independent of task schema.
    disclosure_schema : dict[str, list[str]]
        Task name → list of permitted attribute keys.
        If a task is not present, all non-forbidden attributes are eligible.
    """

    forbidden_attributes: frozenset[str] = dc_field(
        default=frozenset(), hash=False
    )
    disclosure_schema: dict[str, list[str]] = dc_field(
        default_factory=dict, hash=False
    )


# ------------------------------------------------------------------ #
#  Engine                                                              #
# ------------------------------------------------------------------ #


class SelectiveDisclosureEngine:
    """
    Selective Disclosure Engine.

    Produces an SDPresentation from a full credential dict, applying
    ALWAYS_PROTECT constraints, policy-level forbids, and task schemas.

    One instance may be reused for multiple disclosures (no per-call
    mutable state).  Each call to ``disclose()`` produces a fresh
    credential ID (vc_id) and fresh per-attribute salts.

    Parameters
    ----------
    domain_policy : SimpleDomainPolicy
        The domain policy controlling what may be disclosed.

    Usage
    -----
        policy = SimpleDomainPolicy(
            forbidden_attributes=frozenset({"policy_number"}),
            disclosure_schema={"eligibility_check": ["age", "insurance_active"]},
        )
        engine = SelectiveDisclosureEngine(domain_policy=policy)
        presentation = engine.disclose(
            data=FULL_PATIENT_RECORD,
            task="eligibility_check",
            requester="insurance-agent-01",
            issuer="hospital-agent-01",
            subject_id="patient-42",
        )
    """

    def __init__(self, domain_policy: SimpleDomainPolicy) -> None:
        self._policy = domain_policy

    def disclose(
        self,
        data: dict[str, Any],
        task: str,
        requester: str,
        issuer: str,
        subject_id: str,
    ) -> SDPresentation:
        """
        Produce a selective disclosure presentation from a credential dict.

        Filtering order (first matching rule wins):
            1. Key in ALWAYS_PROTECT → redacted, reason "ALWAYS_PROTECTED"
            2. Key in policy.forbidden_attributes → redacted, reason "POLICY_FORBIDDEN"
            3. Task schema exists and key not in schema → redacted, reason "NOT_IN_SCHEMA"
            4. Otherwise → disclosed with a fresh salt/commitment OpeningProof

        For each disclosed attribute a fresh 128-bit salt is generated and
        a SHA-256 commitment is computed.  Both are stored in the
        attribute_proofs dict.

        Parameters
        ----------
        data : dict[str, Any]
            Full credential attributes.  Must not be mutated during the call.
        task : str
            Task name (e.g. "eligibility_check").  Used for schema lookup.
        requester : str
            Requesting agent ID.  Binds the presentation to its recipient.
        issuer : str
            Issuer agent ID.  Recorded in every OpeningProof.
        subject_id : str
            Subject identifier.  Used for audit logging only; not included
            in the returned presentation or any proof field.

        Returns
        -------
        SDPresentation
            A frozen presentation object ready for transmission.
        """
        if not task:
            raise ValueError("task must not be empty")
        if not requester:
            raise ValueError("requester must not be empty")
        if not issuer:
            raise ValueError("issuer must not be empty")

        vc_id = str(uuid.uuid4())

        # Determine which keys the task schema allows (if any schema is defined)
        schema_keys: set[str] | None = None
        if task in self._policy.disclosure_schema:
            schema_keys = set(self._policy.disclosure_schema[task])

        disclosed: dict[str, Any] = {}
        redacted: list[str] = []
        reasons: dict[str, str] = {}
        proofs: dict[str, OpeningProof] = {}

        for key, value in data.items():
            # Layer 1: structural always-protect
            if key in SensitiveAttributeRegistry.ALWAYS_PROTECT:
                redacted.append(key)
                reasons[key] = _REASON_ALWAYS_PROTECTED
                _log.debug("SD: redacted key=%r reason=ALWAYS_PROTECTED", key)
                continue

            # Layer 2: policy-level forbid
            if key in self._policy.forbidden_attributes:
                redacted.append(key)
                reasons[key] = _REASON_POLICY_FORBIDDEN
                _log.debug("SD: redacted key=%r reason=POLICY_FORBIDDEN", key)
                continue

            # Layer 3: task schema restriction
            if schema_keys is not None and key not in schema_keys:
                redacted.append(key)
                reasons[key] = _REASON_NOT_IN_SCHEMA
                _log.debug("SD: redacted key=%r reason=NOT_IN_SCHEMA", key)
                continue

            # Attribute passes all filters — disclose with fresh salt/commitment
            salt = generate_salt()
            commitment = compute_commitment(salt, key, value)
            disclosed[key] = value
            proofs[key] = OpeningProof(
                commitment=commitment,
                salt=salt,
                attribute_key=key,
                vc_id=vc_id,
                issuer=issuer,
            )
            _log.debug(
                "SD: disclosed key=%r salt=%s... commitment=%s...",
                key,
                salt[:8],
                commitment[:8],
            )

        _log.info(
            "SD disclose: task=%r subject=%r disclosed=%d redacted=%d vc_id=%s",
            task,
            subject_id,
            len(disclosed),
            len(redacted),
            vc_id,
        )

        return SDPresentation(
            presentation_type="sd-presentation-v2",
            vc_id=vc_id,
            issuer=issuer,
            requester=requester,
            task=task,
            disclosed_attributes=disclosed,
            redacted_keys=redacted,
            redaction_reasons=reasons,
            attribute_proofs=proofs,
            issued_at=time.time(),
        )
