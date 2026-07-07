# ACSO-A2A — Engineering Roadmap and Next Steps

**Last updated:** 2026-07-01 (SD subsystem complete)  
**Current state:** 141/141 tests passing, Phase 1 ~65% complete, webapp API+UI foundation complete  
**Tasks ordered by dependency** (a task cannot start until all its dependencies are done)

---

## Immediate Action Before Any Implementation

```
git init
git add -A
git commit -m "v2-phase1-zkp: Fiat-Shamir ZKP prover+verifier, 61 tests passing"
```

This is not optional. The repository has no version control. A single filesystem error could
destroy all completed work.

Also: `pip install pyyaml` — required for Phase 3 YAML loading.

---

## Webapp — What to Do Next (Post-Foundation)

The webapp foundation is complete. The next webapp tasks are **wiring** existing stubs to real implementations
as each acso/ subsystem is finished:

| When acso/ module ships... | Wire it to webapp by... |
|----------------------------|-------------------------|
| `acso/crypto/selective_disclosure/` | Replace `PrivacyServiceStub.sanitize()` in `webapp/backend/app/privacy/interfaces.py` |
| `acso/crypto/zkp/` (v2 API) | Replace `ZKPServiceStub` in `webapp/backend/app/zkp/interfaces.py` |
| `acso/trust/` engine | Replace `TrustEngineStub` in `webapp/backend/app/trust/interfaces.py` |
| `acso/privacy/dp/` | Replace `PrivacyServiceStub.remaining()` and `sanitize()` |
| Full orchestration pipeline | Wire `verification_service.process()` in `webapp/backend/app/services/verification_service.py` |

**To start the webapp locally:**
```bash
# Backend
cd webapp/backend
pip install -r requirements.txt
python -m app.main

# Frontend (separate terminal)
cd webapp/frontend
npm install
npm run dev
# → http://localhost:5173
# → API at http://localhost:8000 (with Swagger at /docs)
```

---

## ✅ Task 1 — Selective Disclosure Types (COMPLETE)

| Property | Value |
|----------|-------|
| **Priority** | ~~CRITICAL~~ DONE |
| **Estimated LOC** | ~80 |
| **Estimated effort** | 0.5 days |
| **Dependencies** | `acso/core/exceptions.py` ✅, `acso/core/registry.py` ✅ |
| **Files to create** | `acso/crypto/selective_disclosure/__init__.py`, `acso/crypto/selective_disclosure/types.py` |
| **Tests required** | None for types alone; tested via engine tests |

### Definition of Done

`OpeningProof` and `SDPresentation` are frozen dataclasses with validated fields.
`from acso.crypto.selective_disclosure.types import OpeningProof, SDPresentation` imports cleanly.

### Implementation Specification

**`types.py`:**

```python
from __future__ import annotations
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any

@dataclass(frozen=True)
class OpeningProof:
    """Salt-based hash commitment for a single disclosed attribute."""
    hash: str          # 64 hex chars — SHA-256(salt|key|json(value))
    salt: str          # 32 hex chars — 16-byte CSPRNG via secrets.token_hex(16)
    vc_id: str         # credential identifier (e.g. UUID)
    issuer: str        # issuer agent ID

    def __post_init__(self) -> None:
        if len(self.hash) != 64:
            raise ValueError(f"hash must be 64 hex chars, got {len(self.hash)}")
        if len(self.salt) != 32:
            raise ValueError(f"salt must be 32 hex chars, got {len(self.salt)}")

@dataclass(frozen=True)
class SDPresentation:
    """Selective disclosure presentation (output of SDEngine.disclose())."""
    type: str                                          # "sd-presentation-v2"
    vc_id: str
    issuer: str
    requester: str
    task: str
    disclosed_attributes: dict[str, Any] = field(default_factory=dict, hash=False)
    redacted_keys: list[str] = field(default_factory=list, hash=False)
    redaction_reasons: dict[str, str] = field(default_factory=dict, hash=False)
    attribute_proofs: dict[str, OpeningProof] = field(default_factory=dict, hash=False)
    issued_at: float = 0.0
    presentation_version: str = "acso-sd-v2"
```

### Expected Risks

None. This is pure data modelling.

---

## ✅ Task 2 — Selective Disclosure Engine (COMPLETE)

| Property | Value |
|----------|-------|
| **Priority** | ~~CRITICAL~~ DONE — BLOCKER 02 resolved |
| **Estimated LOC** | ~130 |
| **Estimated effort** | 1.5 days |
| **Dependencies** | Task 1, `acso/core/registry.py` ✅, `acso/privacy/randomness.py` ✅ |
| **Files to create** | `acso/crypto/selective_disclosure/engine.py` |
| **Tests required** | `tests/unit/crypto/test_sd_engine.py` |

### Definition of Done

- `SDEngine.disclose(FULL_PATIENT_RECORD, "eligibility_check", ...)` returns an `SDPresentation`
  where `disease`, `ssn`, `name`, `dob`, `diagnosis`, `raw_diagnosis`, `address`, `identity` are
  all absent from `disclosed_attributes`
- Each `OpeningProof` in `attribute_proofs` has a non-empty `salt`
- `redaction_reasons` maps every redacted key to its reason string
- All new tests pass; all 61 existing tests still pass

### Implementation Specification

**`engine.py`:**

```python
import hashlib, json, logging, secrets, uuid
from dataclasses import dataclass, field as dc_field
from typing import Any
from acso.core.registry import SensitiveAttributeRegistry
from acso.crypto.selective_disclosure.types import OpeningProof, SDPresentation

_log = logging.getLogger(__name__)

# Temporary domain policy until acso/orchestration/policy_loader.py is written
@dataclass(frozen=True)
class SimpleDomainPolicy:
    forbidden_attributes: frozenset[str] = frozenset()
    disclosure_schema: dict[str, list[str]] = dc_field(default_factory=dict)

class SelectiveDisclosureEngine:
    def __init__(self, domain_policy: SimpleDomainPolicy) -> None:
        self._policy = domain_policy

    def disclose(self, data: dict[str, Any], task: str, requester: str,
                 issuer: str, subject_id: str) -> SDPresentation:
        vc_id = str(uuid.uuid4())
        import time
        disclosed: dict[str, Any] = {}
        redacted: list[str] = []
        reasons: dict[str, str] = {}
        proofs: dict[str, OpeningProof] = {}

        allowed_keys = set(self._policy.disclosure_schema.get(task, list(data.keys())))

        for key, value in data.items():
            if key in SensitiveAttributeRegistry.ALWAYS_PROTECT:
                redacted.append(key)
                reasons[key] = "ALWAYS_PROTECTED"
            elif key in self._policy.forbidden_attributes:
                redacted.append(key)
                reasons[key] = "POLICY_FORBIDDEN"
            elif key not in allowed_keys:
                redacted.append(key)
                reasons[key] = "NOT_IN_SCHEMA"
            else:
                disclosed[key] = value
                salt = secrets.token_hex(16)          # 32 hex chars
                canonical_value = json.dumps(value, sort_keys=True, separators=(',', ':'))
                hash_val = hashlib.sha256(
                    salt.encode() + b"|" + key.encode() + b"|" + canonical_value.encode()
                ).hexdigest()
                proofs[key] = OpeningProof(hash=hash_val, salt=salt, vc_id=vc_id, issuer=issuer)
                _log.debug("SD: disclosed key=%r salt=%s...", key, salt[:8])

        _log.info("SD disclose: task=%r disclosed=%d redacted=%d",
                  task, len(disclosed), len(redacted))
        return SDPresentation(
            type="sd-presentation-v2",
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
```

### Tests to write (`tests/unit/crypto/test_sd_engine.py`)

U-SD-01: `test_salt_present_in_each_opening_proof` — all `OpeningProof.salt` are 32 hex chars  
U-SD-02: `test_disease_never_disclosed` — `disease` in FULL_PATIENT_RECORD → not in disclosed  
U-SD-03: `test_ssn_name_dob_never_disclosed` — all ALWAYS_PROTECT keys absent  
U-SD-04: `test_policy_forbidden_key_not_disclosed` — forbidden_attributes respected  
U-SD-05: `test_schema_restriction_works` — keys not in disclosure_schema are redacted  
U-SD-06: `test_redaction_reasons_populated` — reason per redacted key  
U-SD-07: `test_disclosure_schema_empty_discloses_all_non_sensitive` — no schema = all non-sensitive keys

### Expected Risks

`SimpleDomainPolicy` is a temporary shim. It will be replaced when `policy_loader.py` is written
in Phase 3. Keep the dependency explicit so the replacement is obvious.

---

## ✅ Task 3 — Selective Disclosure Verifier (COMPLETE)

| Property | Value |
|----------|-------|
| **Priority** | ~~CRITICAL~~ DONE — BLOCKER 02 resolved |
| **Estimated LOC** | ~110 |
| **Estimated effort** | 1 day |
| **Dependencies** | Task 1, Task 2 |
| **Files to create** | `acso/crypto/selective_disclosure/verifier.py` |
| **Tests required** | `tests/unit/crypto/test_sd_verifier.py` |

### Definition of Done

- `SDVerifier.verify(presentation)` does real SHA-256 comparison using transmitted salt
- `"verifiable": True` does NOT appear anywhere in the code
- Tampered value → `invalid_attrs` populated
- Tampered salt → `invalid_attrs` populated
- Missing proof → `missing_proofs` populated

### Implementation Specification

```python
import hashlib, hmac, json, logging
from dataclasses import dataclass, field
from acso.crypto.selective_disclosure.types import SDPresentation

_log = logging.getLogger(__name__)

@dataclass(frozen=True)
class SDVerificationResult:
    verified: bool                                       # True iff all disclosed attrs valid
    valid_attrs: list[str] = field(default_factory=list, hash=False)
    invalid_attrs: list[str] = field(default_factory=list, hash=False)
    missing_proofs: list[str] = field(default_factory=list, hash=False)

class SDVerifier:
    def verify(self, presentation: SDPresentation) -> SDVerificationResult:
        valid, invalid, missing = [], [], []
        for key, value in presentation.disclosed_attributes.items():
            if key not in presentation.attribute_proofs:
                missing.append(key)
                continue
            opening = presentation.attribute_proofs[key]
            canonical = json.dumps(value, sort_keys=True, separators=(',', ':'))
            expected = hashlib.sha256(
                opening.salt.encode() + b"|" + key.encode() + b"|" + canonical.encode()
            ).hexdigest()
            if hmac.compare_digest(opening.hash, expected):
                valid.append(key)
            else:
                invalid.append(key)
                _log.warning("SD verify: hash mismatch for key=%r", key)
        all_valid = (len(invalid) == 0 and len(missing) == 0)
        return SDVerificationResult(
            verified=all_valid,
            valid_attrs=valid,
            invalid_attrs=invalid,
            missing_proofs=missing,
        )
```

### Tests to write (`tests/unit/crypto/test_sd_verifier.py`)

U-SDV-01: `test_valid_presentation_verifies` — `verified=True`, all attrs in `valid_attrs`  
U-SDV-02: `test_tampered_value_invalidates` — change disclosed value → `invalid_attrs`  
U-SDV-03: `test_tampered_salt_invalidates` — change opening proof salt → `invalid_attrs`  
U-SDV-04: `test_missing_proof_reported` — attr in `disclosed_attributes` but not in `attribute_proofs` → `missing_proofs`  
U-SDV-05: `test_no_hardcoded_verifiable_flag` — grep the module for `"verifiable"` → not found

---

## Task 4 — HMAC Transport Integrity

| Property | Value |
|----------|-------|
| **Priority** | CRITICAL — BLOCKER 09 |
| **Estimated LOC** | ~120 |
| **Estimated effort** | 1.5 days |
| **Dependencies** | `acso/message/format.py` ✅ |
| **Files to create** | `acso/transport/__init__.py`, `acso/transport/integrity.py` |
| **Tests required** | `tests/unit/transport/test_integrity.py`, `tests/adversarial/test_downgrade_attacks.py` |

### Definition of Done

- `MessageIntegrityLayer.seal(message, session_key)` returns `ACSOMessage` with `hmac_tag` populated
- `MessageIntegrityLayer.verify(message, session_key)` returns `IntegrityResult(valid=False)` if `security_mode` is tampered
- Flipping `security_mode = "ZKP"` → `"PLAIN"` on a sealed message causes verify to fail

### Implementation Specification

`canonical_bytes(message)` joins fields 1–11 with `b"|"`:
```python
parts = [
    message.transaction_id.encode(),
    message.nonce.encode(),
    message.timestamp_iso.encode(),
    message.protocol_version.encode(),
    message.requester_id.encode(),
    message.target_id.encode(),
    message.task.encode(),
    message.domain.encode(),
    str(message.security_mode).encode(),   # field 9 — mode downgrade prevention
    json.dumps(message.secured_payload, sort_keys=True, separators=(',', ':')).encode(),
    json.dumps(message.proof, sort_keys=True, separators=(',', ':')).encode(),
]
return b"|".join(parts)
```

`seal()` uses `hmac.new(session_key, canonical_bytes(message), hashlib.sha256).hexdigest()`.  
Returns `dataclasses.replace(message, hmac_tag=computed_tag)`.

`verify()` computes expected HMAC and uses `hmac.compare_digest(message.hmac_tag, expected)`.

### Tests to write

U-INT-01: `test_seal_populates_hmac_tag`  
U-INT-02: `test_verify_valid_sealed_message`  
U-INT-03: `test_tampered_security_mode_fails` ← the key test for BLOCKER 09  
U-INT-04: `test_tampered_payload_fails`  
U-INT-05: `test_wrong_session_key_fails`  
U-INT-06: `test_unseal_message_fails` (hmac_tag="" → verify fails)  
U-INT-07: `test_seal_is_idempotent_structure` (sealed message is still a valid ACSOMessage)  
A-DWN-01: `test_flip_zkp_to_plain_detected`  
A-DWN-02: `test_flip_sd_to_dp_detected`

---

## Task 5 — Nonce Manager

| Property | Value |
|----------|-------|
| **Priority** | HIGH |
| **Estimated LOC** | ~90 |
| **Estimated effort** | 1 day |
| **Dependencies** | `acso/core/exceptions.py` ✅ |
| **Files to create** | `acso/transport/nonce.py` |
| **Tests required** | `tests/unit/transport/test_nonce_manager.py`, `tests/adversarial/test_replay_attacks.py` |

### Definition of Done

- `NonceManager.consume(nonce, timestamp_iso)` raises `ReplayDetected` on second call with same nonce
- `NonceManager.consume()` raises `MessageExpired` if `|now - timestamp| > skew_window_seconds`
- `NonceManager.generate()` returns 32 hex chars (CSPRNG)

### Implementation Specification

```python
class NonceManager:
    def __init__(self, skew_window_seconds: int = 300) -> None:
        self._skew = skew_window_seconds
        self._consumed: set[str] = set()

    def generate(self) -> str:
        return secrets.token_hex(16)

    def consume(self, nonce: str, timestamp_iso: str) -> None:
        import datetime
        now = datetime.datetime.now(datetime.timezone.utc)
        msg_time = datetime.datetime.fromisoformat(timestamp_iso)
        age = abs((now - msg_time).total_seconds())
        if age > self._skew:
            raise MessageExpired(nonce, age, self._skew)
        if nonce in self._consumed:
            raise ReplayDetected(nonce)
        self._consumed.add(nonce)
```

---

## Task 6 — Complete Adversarial Test Suite

| Property | Value |
|----------|-------|
| **Priority** | HIGH |
| **Estimated LOC** | ~250 |
| **Estimated effort** | 1 day |
| **Dependencies** | Tasks 2, 3, 4, 5 complete |
| **Files to create** | `tests/adversarial/test_downgrade_attacks.py`, `tests/adversarial/test_replay_attacks.py`, `tests/adversarial/test_malformed_messages.py` |

Key tests:  
A-DWN-01 through A-DWN-05: All security mode flips detected by HMAC verifier  
A-REP-01: ZKP proof replay (existing test in forged_proofs, also test at message level)  
A-REP-02: Message nonce replay  
A-REP-03: Expired message (> 300s old)  
A-MAL-01 through A-MAL-06: Missing fields, wrong protocol_version, empty transaction_id, etc.

---

## Task 7 — DP Mechanisms

| Property | Value |
|----------|-------|
| **Priority** | HIGH — Phase 2 |
| **Estimated LOC** | ~180 |
| **Estimated effort** | 2 days |
| **Dependencies** | `acso/privacy/randomness.py` ✅ |
| **Files to create** | `acso/privacy/mechanisms.py` |
| **Tests required** | `tests/unit/privacy/test_mechanisms.py` |

### Implementation Specification

All mechanisms accept `randomness: RandomnessSource`. No `random.uniform()` calls.

**Laplace mechanism:**
```python
u = randomness.uniform(-0.5, 0.5)
noise = -(delta_f / epsilon) * math.copysign(1, u) * math.log(1 - 2 * abs(u))
result = max(clip_min, min(clip_max, value + noise))
```

**RandomizedResponse (boolean):**
```python
p_true = math.exp(epsilon) / (1 + math.exp(epsilon))
if randomness.float01() < p_true:
    return input_value
else:
    return not input_value
```

**Exponential (categorical):**  
Candidates weighted ∝ `exp(epsilon × utility(c) / (2 × delta_u))`.  
Use `randomness.choice(candidates, weights=normalised_weights)`.

**Geometric (discrete integer):**  
`p = 1 - math.exp(-epsilon)`. Sample geometric distribution via `math.floor(math.log(randomness.float01()) / math.log(1 - p))`.

### Tests to write

U-DP-01 through U-DP-09:
- Statistical tests: Laplace mean ≈ 0, variance ≈ 2(Δf/ε)²
- RandomizedResponse: P(output=T|input=T) ≈ exp(ε)/(1+exp(ε))
- Input/output types preserved
- All mechanisms raise `ValueError` for ε ≤ 0
- Seeded reproducibility: same seed → same outputs

---

## Task 8 — DP Budget Ledger

| Property | Value |
|----------|-------|
| **Priority** | HIGH — Phase 2 |
| **Estimated LOC** | ~100 |
| **Estimated effort** | 1 day |
| **Dependencies** | `acso/core/exceptions.py` ✅ |
| **Files to create** | `acso/privacy/ledger.py` |
| **Tests required** | `tests/unit/privacy/test_ledger.py` |

### Definition of Done

- `ledger.deduct(subject_id, transaction_epsilon)` raises `BudgetExhausted` BEFORE recording when limit exceeded
- `total_consumed(subject_id) = Σ entry.total_transaction_epsilon` (Dwork 2006 Theorem 3.14)
- In-memory ledger; no persistence (research prototype)

```python
@dataclass(frozen=True)
class BudgetEntry:
    transaction_id: str
    subject_id: str
    total_transaction_epsilon: float
    timestamp_iso: str

class PrivacyBudgetLedger:
    def __init__(self, ceiling: float) -> None:
        self._ceiling = ceiling
        self._entries: dict[str, list[BudgetEntry]] = {}

    def total_consumed(self, subject_id: str) -> float:
        return sum(e.total_transaction_epsilon for e in self._entries.get(subject_id, []))

    def deduct(self, subject_id: str, transaction_epsilon: float, tx_id: str) -> None:
        new_total = self.total_consumed(subject_id) + transaction_epsilon
        if new_total > self._ceiling:
            raise BudgetExhausted(subject_id, self.total_consumed(subject_id), self._ceiling)
        import datetime
        entry = BudgetEntry(tx_id, subject_id, transaction_epsilon,
                            datetime.datetime.now(datetime.timezone.utc).isoformat())
        self._entries.setdefault(subject_id, []).append(entry)
```

---

## Task 9 — DP Field Policy Registry

| Property | Value |
|----------|-------|
| **Priority** | HIGH — Phase 2 |
| **Estimated LOC** | ~80 |
| **Estimated effort** | 1 day |
| **Dependencies** | Tasks 7, 8; `PyYAML` must be installed |
| **Files to create** | `acso/privacy/field_policies.py`, `configs/epsilon_config.yaml` |

### `configs/epsilon_config.yaml` content

```yaml
version: "1.0"
fields:
  age:
    mechanism: laplace
    epsilon: 1.0
    sensitivity: 5.0
    clip_range: [0, 120]
  insurance_active:
    mechanism: randomized_response
    epsilon: 1.0
  disease_category:
    mechanism: exponential
    epsilon: 1.0
    candidates: ["respiratory", "cardiovascular", "musculoskeletal", "neurological", "other"]
    delta_utility: 1.0
  fraud_flag:
    mechanism: randomized_response
    epsilon: 2.0
  # ALWAYS_PROTECT keys are REDACT regardless of what appears here
  disease:
    action: redact
  diagnosis:
    action: redact
  ssn:
    action: redact
  name:
    action: redact
  identity:
    action: redact
  address:
    action: redact
  dob:
    action: redact
  raw_diagnosis:
    action: redact
unknown_field_action: drop
global_ceiling: 10.0
```

---

## Task 10 — All YAML Config Files

| Property | Value |
|----------|-------|
| **Priority** | HIGH — blocks Phase 3 |
| **Estimated LOC** | ~200 (YAML, not Python) |
| **Estimated effort** | 0.5 days |
| **Dependencies** | None (YAML files have no code dependencies) |
| **Files to create** | 11 YAML files in `configs/` |

### Key config values

**`configs/policies/regulations/hipaa.yaml`:**
```yaml
name: HIPAA-Basic
version: "1.0"
max_risk_allowed: 85          # was 100 in v1 (dead code)
forbidden_attributes:
  - disease
  - diagnosis
  - raw_diagnosis
  - ssn
  - name
  - identity
  - dob
requires_consent: true
audit_required: true
```

**`configs/policies/domains/medical.yaml`:**
```yaml
name: medical
version: "1.0"
parent_regulation: HIPAA-Basic
max_risk_allowed: 75           # tighter than hipaa.yaml (allowed)
min_strategy: SD
disclosure_schema:
  eligibility_check: [insurance_active, age, disease_category]
  claim_verification: [insurance_active, policy_number]
  risk_assessment: [age]
  fraud_investigation: [fraud_flag, insurance_active]
```

**`configs/risk_config.yaml`:**
```yaml
task_base_scores:
  eligibility_check: 40
  claim_verification: 55
  treatment_authorisation: 70
  fraud_investigation: 65
  risk_assessment: 30
  generic_query: 20
attribute_modifiers:
  disease: 25
  ssn: 20
  diagnosis: 20
  name: 10
  identity: 15
  insurance_active: 10
  policy_number: 15
  age: 5
  disease_category: 8
trust_tier_modifiers:
  VERIFIED: -20
  ESTABLISHED: -10
  PROVISIONAL: 0
  RESTRICTED: 15
  UNTRUSTED: 30
thresholds:
  CRITICAL: 90
  HIGH: 70
  MEDIUM: 45
  LOW: 20
  MINIMAL: 0
```

**`configs/strategy_config.yaml`** (5×5 risk×trust table):
```yaml
table:
  CRITICAL:
    VERIFIED: BLOCKED
    ESTABLISHED: BLOCKED
    PROVISIONAL: BLOCKED
    RESTRICTED: BLOCKED
    UNTRUSTED: BLOCKED
  HIGH:
    VERIFIED: ZKP
    ESTABLISHED: ZKP
    PROVISIONAL: ZKP
    RESTRICTED: BLOCKED
    UNTRUSTED: BLOCKED
  MEDIUM:
    VERIFIED: SD
    ESTABLISHED: ZKP
    PROVISIONAL: ZKP
    RESTRICTED: BLOCKED
    UNTRUSTED: BLOCKED
  LOW:
    VERIFIED: DP
    ESTABLISHED: SD
    PROVISIONAL: ZKP
    RESTRICTED: ZKP
    UNTRUSTED: BLOCKED
  MINIMAL:
    VERIFIED: PLAIN
    ESTABLISHED: DP
    PROVISIONAL: SD
    RESTRICTED: ZKP
    UNTRUSTED: BLOCKED
strategy_order: [ZKP, SD, DP, PLAIN]
```

**`configs/trust_config.yaml`:**
```yaml
tier_thresholds:
  VERIFIED: 0.85
  ESTABLISHED: 0.65
  PROVISIONAL: 0.40
  RESTRICTED: 0.20
  UNTRUSTED: 0.0
default_tier: PROVISIONAL
score_mutations:
  proof_verified: +0.05
  proof_failed: -0.10
  policy_violation: -0.20
  anomaly_detected: -0.15
decay_per_hour: 0.01
```

---

## Task 11 — Risk Analyzer v2

| Property | Value |
|----------|-------|
| **Priority** | HIGH — Phase 3 |
| **Estimated LOC** | ~120 |
| **Estimated effort** | 1 day |
| **Dependencies** | Task 10 (risk_config.yaml), `acso/core/registry.py` ✅ |
| **Files to create** | `acso/orchestration/risk_analyzer.py` |

### Definition of Done

- No `sensitivity_hint` parameter anywhere
- `RiskLevel` enum has: CRITICAL, HIGH, MEDIUM, LOW, MINIMAL
- Risk score ≥ 90 → `RiskLevel.CRITICAL` → strategy table always returns BLOCKED
- `SENSITIVE_FOR_RISK` from `SensitiveAttributeRegistry` used for attribute modifiers

---

## Task 12 — Trust Engine

| Property | Value |
|----------|-------|
| **Priority** | HIGH — Phase 3 |
| **Estimated LOC** | ~130 |
| **Estimated effort** | 2 days |
| **Dependencies** | Task 10 (trust_config.yaml) |
| **Files to create** | `acso/orchestration/trust_engine.py` |

### Definition of Done

- `TrustEngine.tier_for(agent_id)` returns `PROVISIONAL` for unknown agents
- Agents cannot self-certify via request fields
- `mutate(agent_id, event_type)` updates score using `trust_config.yaml` mutations

---

## Task 13 — Policy Loader

| Property | Value |
|----------|-------|
| **Priority** | HIGH — Phase 3 |
| **Estimated LOC** | ~150 |
| **Estimated effort** | 2 days |
| **Dependencies** | Task 10 (all policy YAMLs), `PyYAML` installed |
| **Files to create** | `acso/orchestration/policy_loader.py` |

### Definition of Done

- `PolicyLoader.load_regulation("hipaa")` parses `configs/policies/regulations/hipaa.yaml`
- `PolicyLoader.load_domain("medical")` parses domain YAML and validates against parent regulation
- `PolicyHierarchyViolation` raised if child `max_risk_allowed > parent max_risk_allowed`

---

## Task 14 — Strategy Selector

| Property | Value |
|----------|-------|
| **Priority** | HIGH — Phase 3 |
| **Estimated LOC** | ~90 |
| **Estimated effort** | 1 day |
| **Dependencies** | Task 10 (strategy_config.yaml), Task 13 |
| **Files to create** | `acso/orchestration/strategy_selector.py` |

---

## Task 15 — Policy Engine v2

| Property | Value |
|----------|-------|
| **Priority** | HIGH — Phase 3 |
| **Estimated LOC** | ~110 |
| **Estimated effort** | 1 day |
| **Dependencies** | Task 13 |
| **Files to create** | `acso/orchestration/policy_engine.py` |

### Definition of Done

- `max_risk_allowed: 85` in hipaa.yaml is enforced (not 100)
- `disease` in `forbidden_attributes` causes BLOCKED when detected in disclosure
- `PolicyHierarchyViolation` raised at load time if hierarchy is violated

---

## Task 16 — OrchestratorContext

| Property | Value |
|----------|-------|
| **Priority** | HIGH — Phase 3 |
| **Estimated LOC** | ~60 |
| **Estimated effort** | 0.5 days |
| **Dependencies** | `acso/message/format.py` ✅ |
| **Files to create** | `acso/orchestration/context.py` |

`OrchestratorContext` is the ONE intentionally mutable type in `acso/`. It accumulates state
across the 12 pipeline stages within a single request. Do not use `frozen=True`.

---

## Task 17 — SecurityOrchestrator (Pipeline)

| Property | Value |
|----------|-------|
| **Priority** | HIGH — Phase 3 — highest complexity |
| **Estimated LOC** | ~300 |
| **Estimated effort** | 3 days |
| **Dependencies** | Tasks 2, 3, 4, 5, 7, 8, 9, 11, 12, 14, 15, 16 |
| **Files to create** | `acso/orchestration/pipeline.py` |
| **Tests required** | Full integration test suite (`tests/integration/`) |

### Definition of Done

- `SecurityOrchestrator.process(agent_request, raw_data) → ACSOMessage` completes full 12-stage pipeline
- `disease` never in `message.secured_payload`
- BLOCKED strategy → `PipelineAborted` raised, not returned
- All integration tests pass

---

## Task 18 — Unified Audit System

| Property | Value |
|----------|-------|
| **Priority** | MEDIUM — Phase 4 |
| **Estimated LOC** | ~180 |
| **Estimated effort** | 2 days |
| **Dependencies** | Task 16 (OrchestratorContext), Task 17 (pipeline) |
| **Files to create** | `acso/audit/__init__.py`, `acso/audit/types.py`, `acso/audit/engine.py` |

### Definition of Done

- Single `AuditEngine` instance per pipeline; receives events from all 12 stages
- All events for one request share `transaction_id`
- `chain_hash[n] = SHA-256(chain_hash[n-1] | canonical_bytes(event[n]))`
- No raw attribute values in audit log (only keys and counts)
- `ChainIntegrityError` raised if chain is tampered

---

## Task 19 — Demo Replacement

| Property | Value |
|----------|-------|
| **Priority** | MEDIUM — Phase 3 |
| **Estimated LOC** | ~200 |
| **Estimated effort** | 1.5 days |
| **Dependencies** | Task 17 (pipeline), Tasks 2-5 |
| **Files to create** | `acso/demo/__init__.py`, `acso/demo/scenarios.py`, `acso/demo/run_demo.py`, `experiments/scenarios/patient_record.yaml` |

### Definition of Done (resolves BLOCKER 04 and BLOCKER 05)

- All 5 scenarios use identical `patient_record.yaml` (not engineered data subsets)
- `DemoVerifier.assert_scenario(result, spec)` raises `AssertionError` on failure
- No unconditional `print("[OK]...")` statements
- Strategy emerges from task name × trust tier, not from engineered payload

---

## Task 20 — Integration Tests

| Property | Value |
|----------|-------|
| **Priority** | HIGH — must follow Task 17 |
| **Estimated LOC** | ~400 |
| **Estimated effort** | 2 days |
| **Dependencies** | Task 17 |
| **Files to create** | `tests/integration/test_zkp_pipeline.py`, `tests/integration/test_sd_pipeline.py`, `tests/integration/test_dp_pipeline.py`, `tests/integration/test_policy_enforcement.py` |

---

## Task 21 — Experimental Framework

| Property | Value |
|----------|-------|
| **Priority** | LOW — Phase 5 |
| **Estimated LOC** | ~200 |
| **Estimated effort** | 2 days |
| **Dependencies** | Tasks 17, 18, 19, 20 complete |
| **Files to create** | `configs/experiments/seed.yaml`, `experiments/run_experiments.py`, `tests/benchmarks/` (3 files) |

When creating `configs/experiments/seed.yaml`, update `SeededRandomnessSource` to read from it
instead of checking `_research_mode_override` flag. The constructor guard becomes:
```python
if not self._research_mode_override and not _yaml_says_research_mode():
    raise RuntimeError(...)
```

---

## Dependency Graph Summary

```
Foundations (DONE):
  exceptions.py → registry.py → message/format.py → randomness.py

Phase 1 remaining (IMMEDIATE):
  randomness.py → selective_disclosure/types.py [Task 1 ✅ DONE]
               → selective_disclosure/engine.py [Task 2 ✅ DONE]
               → selective_disclosure/verifier.py [Task 3 ✅ DONE]
  message/format.py → transport/integrity.py [Task 4 ← NEXT]
  exceptions.py → transport/nonce.py [Task 5]
  [Tasks 4,5] → adversarial test suite [Task 6]

Phase 2:
  randomness.py → privacy/mechanisms.py [Task 7]
  exceptions.py → privacy/ledger.py [Task 8]
  [Tasks 7,8] → privacy/field_policies.py + epsilon_config.yaml [Task 9]

Phase 3:
  (write YAML files) [Task 10]
  [Task 10] → risk_analyzer.py [Task 11]
  [Task 10] → trust_engine.py [Task 12]
  [Task 10] → policy_loader.py [Task 13]
  [Task 13] → strategy_selector.py [Task 14]
  [Task 13] → policy_engine.py [Task 15]
  message/format.py → context.py [Task 16]
  [Tasks 2,3,4,5,7,8,9,11,12,14,15,16] → pipeline.py [Task 17] ← CRITICAL PATH
  [Task 17] → demo replacement [Task 19]
  [Task 17] → integration tests [Task 20]

Phase 4:
  [Task 17] → audit/engine.py [Task 18]

Phase 5:
  [Tasks 17-20] → experiments [Task 21]
```

---

## Estimated Time to Publication Readiness

| Phase | Tasks | Estimated Days |
|-------|-------|---------------|
| Phase 1 remaining | 6 | 5 days |
| Phase 2 | 3 | 4 days |
| Phase 3 | 8 | 12 days |
| Phase 4 | 1 | 2 days |
| Phase 5 | 1 | 2 days |
| Phase 6 | 1 | 2 days |
| Phase 7 | publication | 5 days |
| **Total** | | **~32 engineering days** |

This assumes one engineer working focused sessions, no interruptions, no major architecture
changes, and all design decisions already made (they are — see `docs/AI_HANDOFF.md`).
