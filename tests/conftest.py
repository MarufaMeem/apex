"""
Shared pytest fixtures for ACSO v2 tests.

Fixtures are scoped conservatively:
  - ZKPProtocol and ZKPVerifier: function scope (new per test) to avoid
    nonce-set bleed between tests.
  - Patient data constants: module scope (immutable).
"""

import secrets

import pytest

from acso.crypto.zkp.protocol import ZKPProtocol
from acso.crypto.zkp.verifier import ZKPVerifier
from acso.privacy.randomness import CryptographicRandomnessSource


# ------------------------------------------------------------------ #
#  Test data                                                           #
# ------------------------------------------------------------------ #

# Full patient record used across scenarios — contains all possible
# attribute keys including sensitive ones.  Tests that verify exclusion
# of sensitive attributes from proofs/payloads reference this dict.
FULL_PATIENT_RECORD: dict[str, object] = {
    "age": 35,
    "insurance_active": True,
    "policy_number": "POL-2024-XA91",
    "treatment_active": True,
    "disease": "chronic_respiratory",
    "diagnosis": "asthma",
    "raw_diagnosis": "moderate persistent asthma",
    "ssn": "123-45-6789",
    "name": "Jane Doe",
    "identity": "ID-00042",
    "address": "123 Main St",
    "dob": "1989-03-15",
    "disease_category": "respiratory",
    "fraud_flag": False,
}

# Minimal record for predicates that only need insurance/age
MINIMAL_PATIENT_RECORD: dict[str, object] = {
    "age": 35,
    "insurance_active": True,
    "disease_category": "respiratory",
    "fraud_flag": False,
}


# ------------------------------------------------------------------ #
#  Fixtures                                                            #
# ------------------------------------------------------------------ #


@pytest.fixture()
def randomness() -> CryptographicRandomnessSource:
    return CryptographicRandomnessSource()


@pytest.fixture()
def session_id() -> str:
    return f"test-session-{secrets.token_hex(4)}"


@pytest.fixture()
def zkp_protocol(session_id: str, randomness: CryptographicRandomnessSource) -> ZKPProtocol:
    """Fresh ZKPProtocol per test — new prover_key each time."""
    return ZKPProtocol(session_id=session_id, randomness=randomness)


@pytest.fixture()
def zkp_verifier(zkp_protocol: ZKPProtocol) -> ZKPVerifier:
    """ZKPVerifier initialised with the verification_key from zkp_protocol."""
    return ZKPVerifier(zkp_protocol.get_verification_key())


@pytest.fixture()
def fresh_nonce() -> str:
    """32 hex char nonce."""
    return secrets.token_hex(16)
