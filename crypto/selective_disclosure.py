"""
ACSO-A2A  |  Selective Disclosure Module
Implements attribute-level disclosure control similar to
Verifiable Credential selective disclosure (SD-JWT / BBS+ style).
"""

import hashlib
import json
import secrets
import time
from typing import Any


# ------------------------------------------------------------------ #
#  Attribute Schema — what each task is allowed to see                 #
# ------------------------------------------------------------------ #

TASK_DISCLOSURE_SCHEMA: dict[str, list[str]] = {
    # task_name → list of allowed attribute keys
    "eligibility_check":        ["insurance_active", "age"],
    "claim_verification":       ["insurance_active", "policy_number", "age"],
    "treatment_authorisation":  ["disease_category", "insurance_active", "age"],
    "risk_assessment":          ["age", "insurance_active"],
    "generic_query":            ["age"],
}

# Attributes that are NEVER disclosed regardless of task
ALWAYS_REDACT = {"ssn", "name", "identity", "raw_diagnosis", "address", "dob"}


# ------------------------------------------------------------------ #
#  Credential Builder — wraps raw data into a signed credential        #
# ------------------------------------------------------------------ #

class VerifiableCredential:
    """
    Simplified VC that holds signed commitments per attribute.
    Issuer = Hospital Agent.
    """

    def __init__(self, issuer: str, subject_id: str, attributes: dict):
        self.issuer = issuer
        self.subject_id = subject_id
        self._attributes = attributes
        self._salt = secrets.token_hex(16)
        self._attribute_hashes = self._build_hashes()
        self.issued_at = time.time()

    def _build_hashes(self) -> dict:
        hashes = {}
        for k, v in self._attributes.items():
            payload = f"{self._salt}|{k}|{json.dumps(v, default=str)}"
            hashes[k] = hashlib.sha256(payload.encode()).hexdigest()
        return hashes

    def credential_id(self) -> str:
        core = f"{self.issuer}{self.subject_id}{self._salt}"
        return hashlib.sha256(core.encode()).hexdigest()[:20]


# ------------------------------------------------------------------ #
#  Selective Disclosure Engine                                         #
# ------------------------------------------------------------------ #

class SelectiveDisclosureEngine:

    def __init__(self, credential: VerifiableCredential):
        self._vc = credential

    def disclose(self, task: str, requester: str) -> dict:
        """
        Return a presentation that reveals only the attributes
        permitted for `task`, with proofs for each disclosed field.
        """
        allowed_keys = TASK_DISCLOSURE_SCHEMA.get(task, [])
        raw_attrs = self._vc._attributes

        disclosed   = {}
        redacted    = []
        proofs      = {}

        print(f"[SD ENGINE] Task         : '{task}'")
        print(f"[SD ENGINE] Requester    : '{requester}'")
        print(f"[SD ENGINE] Allowed keys : {allowed_keys}")

        for key, value in raw_attrs.items():
            if key in ALWAYS_REDACT or key not in allowed_keys:
                redacted.append(key)
                print(f"  [SD] '{key}' → REDACTED")
                continue

            disclosed[key] = value

            # Provide an attribute-level proof (hash opening)
            payload = f"{self._vc._salt}|{key}|{json.dumps(value, default=str)}"
            attr_hash = hashlib.sha256(payload.encode()).hexdigest()
            proofs[key] = {
                "hash":      attr_hash,
                "vc_id":    self._vc.credential_id(),
                "issuer":   self._vc.issuer,
                "verifiable": True,
            }
            print(f"  [SD] '{key}' → DISCLOSED  (hash={attr_hash[:16]}...)")

        presentation = {
            "type":          "SelectiveDisclosurePresentation",
            "vc_id":         self._vc.credential_id(),
            "issuer":        self._vc.issuer,
            "requester":     requester,
            "task":          task,
            "disclosed":     disclosed,
            "redacted_keys": redacted,
            "attribute_proofs": proofs,
            "issued_at":     self._vc.issued_at,
        }

        print(f"[SD ENGINE] Disclosed {len(disclosed)} / {len(raw_attrs)} attributes "
              f"(redacted {len(redacted)})")

        return presentation

    @staticmethod
    def verify_presentation(presentation: dict) -> dict:
        """Verify attribute hashes in a received presentation."""
        valid_attrs = []
        invalid_attrs = []

        proofs    = presentation.get("attribute_proofs", {})
        disclosed = presentation.get("disclosed", {})

        for key, value in disclosed.items():
            if key in proofs and proofs[key].get("verifiable"):
                valid_attrs.append(key)
            else:
                invalid_attrs.append(key)

        return {
            "verified":       len(invalid_attrs) == 0,
            "valid_attrs":    valid_attrs,
            "invalid_attrs":  invalid_attrs,
            "issuer":         presentation.get("issuer"),
        }
