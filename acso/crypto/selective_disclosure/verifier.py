"""
ACSO v2 — Selective Disclosure Verifier.

Resolves BLOCKER 02 (verifier side): replaces the v1 SD verifier that
returned a hardcoded boolean True regardless of the actual attribute data,
without performing any real cryptographic check on the transmitted salts.

Verification algorithm
----------------------
For each key in presentation.disclosed_attributes:

    1. Check key present in presentation.attribute_proofs.
       If absent → record in missing_proofs.  Skip commitment check.

    2. Retrieve the OpeningProof for this key.

    3. Verify the salt length is 32 hex chars (guards against malformed proofs).

    4. Recompute expected commitment:
           expected = SHA-256(salt | key | canonical_json(value))
       using the transmitted value and salt.

    5. Constant-time comparison:
           hmac.compare_digest(opening.commitment, expected)
       If they match → attribute is valid.
       If they differ → attribute is invalid (value or salt was tampered).

Final result:
    verified = True  iff  invalid_attrs is empty AND missing_proofs is empty.

The verifier never sees the redacted attributes — they are absent from the
presentation.  The verifier cannot learn their values from the proofs of
disclosed attributes.

Security notes
--------------
- ``hmac.compare_digest`` is used for commitment comparison to prevent
  timing oracles on the hash comparison step.
- The attribute_key is included in the commitment pre-image (bound during
  disclosure) so a proof for key A cannot be substituted for key B.
- The vc_id and issuer fields in OpeningProof are not re-verified here;
  higher-level pipeline validation checks these against the credential store.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from acso.crypto.selective_disclosure.commitment import verify_commitment
from acso.crypto.selective_disclosure.types import OpeningProof, SDPresentation

_log = logging.getLogger(__name__)


# ------------------------------------------------------------------ #
#  Result type                                                         #
# ------------------------------------------------------------------ #


@dataclass(frozen=True)
class SDVerificationResult:
    """
    Outcome of SDVerifier.verify().

    Attributes
    ----------
    verified : bool
        True iff every disclosed attribute has a valid commitment and
        no proofs are missing.  False if any attribute failed or is absent.
    valid_attrs : list[str]
        Keys whose commitments matched the recomputed value.
    invalid_attrs : list[str]
        Keys whose commitments did NOT match — value or salt was tampered.
    missing_proofs : list[str]
        Keys present in disclosed_attributes but absent from attribute_proofs.
    """

    verified: bool
    valid_attrs: list[str] = field(default_factory=list, hash=False)
    invalid_attrs: list[str] = field(default_factory=list, hash=False)
    missing_proofs: list[str] = field(default_factory=list, hash=False)


# ------------------------------------------------------------------ #
#  Verifier                                                            #
# ------------------------------------------------------------------ #


class SDVerifier:
    """
    Selective Disclosure Verifier.

    Stateless — no session keys, no nonce store.  The same instance can
    verify multiple independent presentations without interference.

    Usage
    -----
        verifier = SDVerifier()
        result = verifier.verify(presentation)
        if not result.verified:
            handle_failure(result.invalid_attrs, result.missing_proofs)
    """

    def verify(self, presentation: SDPresentation) -> SDVerificationResult:
        """
        Verify all disclosed attributes in an SDPresentation.

        For each key in ``presentation.disclosed_attributes``:
            - If no OpeningProof exists → added to ``missing_proofs``
            - If proof.salt length is wrong → added to ``invalid_attrs``
            - If commitment recomputation fails → added to ``invalid_attrs``
            - If commitment matches → added to ``valid_attrs``

        Parameters
        ----------
        presentation : SDPresentation
            The presentation to verify.  Must have consistent
            disclosed_attributes and attribute_proofs.

        Returns
        -------
        SDVerificationResult
            ``verified=True`` iff all disclosed attributes are valid and
            no proofs are missing.
        """
        valid: list[str] = []
        invalid: list[str] = []
        missing: list[str] = []

        for key, value in presentation.disclosed_attributes.items():
            opening: OpeningProof | None = presentation.attribute_proofs.get(key)

            # Step 1: proof must exist
            if opening is None:
                missing.append(key)
                _log.warning("SD verify: missing proof for key=%r", key)
                continue

            # Step 2: salt must be well-formed (guards against malformed proofs)
            if len(opening.salt) != 32:
                invalid.append(key)
                _log.warning(
                    "SD verify: malformed salt for key=%r (len=%d)",
                    key,
                    len(opening.salt),
                )
                continue

            # Step 3: recompute commitment and compare (constant-time)
            try:
                matches = verify_commitment(
                    commitment=opening.commitment,
                    salt=opening.salt,
                    key=key,
                    value=value,
                )
            except (ValueError, TypeError) as exc:
                # Malformed commitment length or non-serialisable value
                invalid.append(key)
                _log.warning(
                    "SD verify: commitment check error for key=%r: %s", key, exc
                )
                continue

            if matches:
                valid.append(key)
                _log.debug("SD verify: key=%r commitment OK", key)
            else:
                invalid.append(key)
                _log.warning("SD verify: commitment MISMATCH for key=%r", key)

        all_valid = len(invalid) == 0 and len(missing) == 0
        _log.info(
            "SD verify complete: verified=%s valid=%d invalid=%d missing=%d",
            all_valid,
            len(valid),
            len(invalid),
            len(missing),
        )
        return SDVerificationResult(
            verified=all_valid,
            valid_attrs=valid,
            invalid_attrs=invalid,
            missing_proofs=missing,
        )

    def verify_single(
        self, key: str, value: Any, opening: OpeningProof
    ) -> bool:
        """
        Verify a single attribute commitment.

        Convenience method for callers that already have the opening proof
        and just need a boolean result without building a full presentation.

        Parameters
        ----------
        key : str
            Attribute name.
        value : Any
            Disclosed attribute value.
        opening : OpeningProof
            The OpeningProof for this attribute.

        Returns
        -------
        bool
            True iff the commitment in ``opening`` matches
            ``compute_commitment(opening.salt, key, value)``.
        """
        try:
            return verify_commitment(
                commitment=opening.commitment,
                salt=opening.salt,
                key=key,
                value=value,
            )
        except (ValueError, TypeError):
            return False
