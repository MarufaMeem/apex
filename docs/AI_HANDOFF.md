# ACSO-A2A — Complete AI Engineering Handoff

**For:** The next AI engineer continuing this project  
**Assume:** You have ZERO prior context. Read this entire document before touching any code.  
**Last updated:** 2026-07-01  
**Current state:** 141/141 tests passing, Phase 1 ~65% complete, webapp foundation complete, SD subsystem complete

---

## Project Purpose

You are working on **ACSO-A2A** (Adaptive Cryptographic Security Orchestration for Agent-to-Agent),
a research middleware prototype intended for academic publication (IEEE TDSC / TIFS / ACM CCS /
NDSS / USENIX Security).

**The research claim:** Given a request from one AI agent to another, an autonomous orchestrator
can select the appropriate security strategy (ZKP, Selective Disclosure, DP, or PLAIN) based on
multi-factor risk assessment and trust scoring — without the requesting agent being able to
influence that choice. An insurance agent should receive only what it needs to know (a verified
boolean claim), never the raw patient record it originated from.

**The motivating scenario:** A hospital AI agent needs to prove to an insurance AI agent that a
patient is eligible for a claim, without exposing the patient's raw diagnosis, identity, or medical
history. ACSO sits between them, applies the appropriate proof mechanism, and ensures the insurance
agent only receives authenticated, privacy-preserving output.

**This is a research prototype, not production crypto.** Cryptographic operations use Python stdlib
only (`hashlib`, `hmac`, `secrets`, `random`). There are NO external cryptography libraries
(`pycryptodome`, `cryptography` package, etc.). The ZKP and SD implementations simulate the
protocol logic of Fiat-Shamir and SD-JWT/BBS+ using SHA-256 and HMAC-SHA-256.

---

## Design Philosophy

**1. Agents must not control security parameters.**  
In v1, agents could pass `zkp_statements` (which proof to generate) and `sensitivity_hint` (which
artificially shifts the risk score). Both are removed in v2. The orchestrator decides everything.

**2. A single canonical source for every concept.**  
v1 had four separate `SENSITIVE_ATTRIBUTES` dicts scattered across modules that disagreed with each
other. v2 has one: `SensitiveAttributeRegistry`. Similarly, exceptions live in one file, the wire
format lives in one file, and the ZKP statement→task mapping lives in one file.

**3. Frozen dataclasses everywhere.**  
All data-carrying types use `@dataclass(frozen=True)`. This prevents accidental mutation, makes
objects thread-safe, and makes the protocol easier to reason about.

**4. Layered dependency direction, strictly enforced.**  
`acso.core` → nothing. `acso.message` → only `acso.core`. `acso.crypto` → `acso.core` + 
`acso.privacy`. `acso.orchestration` → everything. Tests → everything. The direction never reverses.

**5. Logging not printing.**  
No `print()` calls in `acso/`. All diagnostic output uses `logging.getLogger(__name__)`.

**6. CSPRNG for all randomness.**  
`random.random()` and `random.uniform()` are banned outside `acso/privacy/randomness.py`.
`CryptographicRandomnessSource` wraps `os.urandom()`. `SeededRandomnessSource` requires
`_research_mode_override=True` to prevent accidental use in production paths.

---

## Repository Layout

```
E:\acsoclaudecode\
│
├── acso/                    ← v2 package (new, in progress)
│   ├── core/
│   │   ├── exceptions.py    ← ALL 15 exception classes live here
│   │   └── registry.py      ← SensitiveAttributeRegistry (single source of truth)
│   ├── message/
│   │   └── format.py        ← ACSOMessage v2, AgentRequest v2, SecurityMode enum
│   ├── privacy/
│   │   └── randomness.py    ← RandomnessSource ABC + 2 implementations
│   └── crypto/
│       ├── zkp/
│       │   ├── types.py             ← ZKPProof, ZKPVerificationResult
│       │   ├── predicates.py        ← 5 predicate classes + get_predicate()
│       │   ├── statement_map.py     ← ZKPTaskStatementMapper
│       │   ├── protocol.py          ← ZKPProtocol (prover, HKDF)
│       │   └── verifier.py          ← ZKPVerifier (9-step algorithm)
│       └── selective_disclosure/
│           ├── __init__.py          ← public API exports
│           ├── types.py             ← OpeningProof, SDPresentation
│           ├── commitment.py        ← generate_salt, compute_commitment, verify_commitment
│           ├── engine.py            ← SelectiveDisclosureEngine, SimpleDomainPolicy
│           └── verifier.py          ← SDVerifier, SDVerificationResult
│
├── agent/                   ← v1 agents (DO NOT IMPORT INTO acso/)
│   ├── base_agent.py
│   ├── hospital_agent.py
│   └── insurance_agent.py
│
├── crypto/                  ← v1 crypto (defective; being replaced)
│   ├── zkp.py               ← DEFECTIVE: string-length check only
│   ├── selective_disclosure.py  ← DEFECTIVE: salt not transmitted
│   └── dp.py                ← DEFECTIVE: non-CSPRNG, wrong composition
│
├── orchestration/           ← v1 orchestration (being replaced)
│   ├── acso_engine.py       ← DEFECTIVE: 7 issues documented
│   ├── policy_engine.py     ← DEFECTIVE: dead policy ceiling
│   ├── risk_analyzer.py     ← DEFECTIVE: sensitivity_hint, wrong default trust
│   └── strategy_selector.py
│
├── protocol/                ← v1 wire format (being replaced)
│   ├── message_format.py    ← v1 AgentRequest (has sensitivity_hint)
│   └── mcp_a2a_layer.py
│
├── demo/
│   └── run_demo.py          ← v1 demo (runnable; defective assertions)
│
├── tests/
│   ├── conftest.py          ← shared fixtures
│   ├── unit/crypto/
│   │   ├── test_zkp_protocol.py   ← 19 tests
│   │   ├── test_zkp_verifier.py   ← 12 tests
│   │   ├── test_zkp_predicates.py ← 17 tests
│   │   ├── test_sd_types.py       ← 15 tests (T-SD-TYPE-01 through 15)
│   │   ├── test_sd_commitment.py  ← 21 tests (T-SD-COM-01 through 17 + cross-type)
│   │   ├── test_sd_engine.py      ← 21 tests (U-SD-01 through 21)
│   │   └── test_sd_verifier.py    ← 23 tests (U-SDV-01 through 20 + 3 integration)
│   └── adversarial/
│       └── test_forged_proofs.py  ← 7 adversarial forgery tests
│
├── docs/                    ← documentation (you are here)
├── pytest.ini
├── (configs/ does not exist yet — needed in Phase 3)
│
└── webapp/                  ← Web UI + API (foundation complete, stubs active)
    ├── backend/
    │   ├── requirements.txt
    │   └── app/
    │       ├── main.py           ← FastAPI app factory + lifespan
    │       ├── core/             ← config, logging, exceptions
    │       ├── models/           ← 8 Pydantic v2 domain models
    │       ├── storage/          ← InMemoryRepository[T]
    │       ├── services/         ← 7 service classes (stubs where needed)
    │       ├── api/              ← 8 route modules + deps + middleware + router
    │       ├── security/         ← mock auth (dev only)
    │       ├── zkp/              ← ZKPServiceStub (raises 501)
    │       ├── privacy/          ← PrivacyServiceStub (raises 501)
    │       ├── trust/            ← TrustEngineStub (PROVISIONAL default)
    │       └── audit/            ← AuditEngine (hash-chained, SHA-256)
    └── frontend/
        ├── package.json / vite.config.ts / tailwind.config.js
        └── src/
            ├── App.tsx           ← Router + ProtectedRoute
            ├── main.tsx          ← React entry point
            ├── types/index.ts    ← All TypeScript types
            ├── context/          ← ThemeContext, AuthContext
            ├── hooks/useApi.ts   ← Generic data-fetching hook
            ├── utils/api.ts      ← Typed API client
            ├── components/
            │   ├── layout/       ← Layout, Sidebar, TopNav
            │   └── ui/           ← 9 reusable components
            └── pages/            ← 18 pages (Login + Dashboard + 15 subsystems + Profile + Settings)
```

**Why three codebases?**  
The v1 prototype exists as a reference and running demo. v2 is being built as a clean replacement.
The webapp adds a production-style API and UI layer that will wire to v2 subsystems as they are completed.
All three are fully independent — no cross-imports.
in the `acso/` package. v1 files are not modified during v2 work. v1 files will be deleted in
Phase 3 once v2 replacement modules have integration test coverage.

---

## Module Overview

### `acso/core/exceptions.py`

**Purpose:** Centralised exception hierarchy. No module defines its own exceptions.  
**Why central:** Exception classes defined in a module that raises them would cause circular imports
when another module imports both the exception class and the raising module.

**Exception tree:**
```
ACSORootError
├── ConfigurationError
│   ├── PolicyNotFound(name)
│   ├── PolicyParseError(path, reason)
│   └── PolicyHierarchyViolation(child, parent, field, child_val, parent_val)
├── UnknownStatementError(statement)
├── UnknownTaskError(task)
├── InsufficientDataError(required_keys: frozenset)
├── ReplayDetected(nonce)
├── MessageExpired(nonce, age_seconds, max_skew)
├── IntegrityCheckFailed(field, expected, got)
├── BudgetExhausted(subject_id, consumed, ceiling)
├── ChainIntegrityError(event_id, expected_hash, got_hash)
├── PipelineAborted(reason, stage, transaction_id)
└── AgentNotRegistered(agent_id)
```

**Who imports this:** Every module in `acso/`.

---

### `acso/core/registry.py`

**Purpose:** Single definition of which attributes are sensitive.

**Critical content:**
```python
ALWAYS_PROTECT = frozenset({
    "disease", "diagnosis", "raw_diagnosis", "ssn",
    "name", "identity", "address", "dob"
})
SENSITIVE_FOR_RISK = ALWAYS_PROTECT | frozenset({
    "insurance_active", "policy_number", "treatment_active", "disease_category"
})
FINANCIAL_IDENTIFIERS = frozenset({
    "policy_number", "account_number", "credit_score", "transaction_history"
})
```

`disease` is in `ALWAYS_PROTECT`. In v1 it was missing from `ALWAYS_REDACT` in
`selective_disclosure.py`. This is a critical fix.

**Who imports this:** `acso/crypto/zkp/predicates.py`, `acso/crypto/selective_disclosure/engine.py`, `acso/orchestration/risk_analyzer.py` (not yet written), tests.

---

### `acso/message/format.py`

**Purpose:** Wire format for all inter-agent communication in v2.

**Key design decisions:**

1. `sensitivity_hint` **removed** from `AgentRequest`. In v1, agents could shift their own risk
   score by claiming data was more or less sensitive. This is BLOCKER 07.

2. `zkp_statements` **removed** from `AgentRequest`. In v1, the requesting agent specified which
   ZKP statements to prove. Now only `ZKPTaskStatementMapper` resolves task→statements.

3. `SecurityMode(str, Enum)` — inherits from `str` so `SecurityMode.ZKP == "ZKP"` is True. Safe
   for JSON serialisation as a plain string.

4. `frozen=True` on all dataclasses. Dict fields (`secured_payload`, `proof`, `context`, 
   `audit_metadata`) use `field(default_factory=dict, hash=False)` to allow frozen hashing on 
   non-dict fields without crashing.

5. `hmac_tag` field exists on `ACSOMessage` but is empty string until `MessageIntegrityLayer.seal()`
   is called (not yet written). The HMAC layer returns a new `ACSOMessage` via `dataclasses.replace`.

**`ACSOMessage` fields (1–13):**
- 1: `transaction_id` — UUID, links all events in a single request
- 2: `nonce` — 32 hex chars, replay prevention
- 3: `timestamp_iso` — ISO 8601
- 4: `protocol_version` — "acso-v2"
- 5: `requester_id` — agent identifier
- 6: `target_id` — agent identifier
- 7: `task` — "eligibility_check", "claim_verification", etc.
- 8: `domain` — "medical", "financial", etc.
- 9: `security_mode` — ZKP / SD / DP / PLAIN / BLOCKED ← covered by HMAC
- 10: `secured_payload` — dict (redacted data, SD presentation, or DP output)
- 11: `proof` — dict (ZKPProof serialised, or empty)
- 12: `audit_metadata` — dict (excluded from HMAC)
- 13: `hmac_tag` — str (excluded from HMAC; IS the HMAC)

Fields 1–11 are covered by HMAC. Fields 12–13 are excluded. The inclusion of `security_mode` at
position 9 prevents mode-downgrade attacks.

---

### `acso/privacy/randomness.py`

**Purpose:** Controlled randomness. Every random value in `acso/` (except `secrets.token_bytes()` 
for key generation) must flow through a `RandomnessSource` instance.

**Classes:**
- `RandomnessSource` (ABC) — `uniform(low, high)`, `float01()`, `choice(population, weights)`
- `CryptographicRandomnessSource` — wraps `random.SystemRandom()` → `os.urandom()`
- `SeededRandomnessSource(seed, *, _research_mode_override=False)` — deterministic; raises 
  `RuntimeError` if `_research_mode_override` is not True

**Why the override flag?** A YAML config (`configs/experiments/seed.yaml`) was specified to control
this, but YAML loading infrastructure doesn't exist yet (Phase 3). The flag is a temporary measure
that achieves the same safety goal: seeded randomness cannot be used by accident in production code.

**Exception:** `ZKPProtocol._prover_key` uses `secrets.token_bytes(32)` directly. This is
intentional — cryptographic key material always uses the strongest available entropy source,
regardless of the injected `RandomnessSource`.

---

### `acso/crypto/zkp/types.py`

**Purpose:** Data types for ZKP proofs; no logic.

**`ZKPProof` (frozen):**
```python
statement: str       # predicate name e.g. "insurance_active"
result: bool         # True/False claim (boolean is revealed to verifier)
commitment: str      # 64 hex chars — SHA-256 binding result to prover_key
challenge: str       # 64 hex chars — SHA-256 of commitment+statement+nonce
response: str        # 64 hex chars — HMAC-SHA-256 over challenge+statement+result
nonce: str           # 32 hex chars — anti-replay token
proof_version: str   # "acso-zkp-v2"
```

`__post_init__` validates field lengths. `to_dict()` and `from_dict()` handle serialisation into
`ACSOMessage.proof`.

---

### `acso/crypto/zkp/predicates.py`

**Purpose:** Evaluable predicate objects. Replaces v1's non-serialisable lambda dict.

**Predicates:**
| Class | Statement key | Required keys | Evaluates |
|-------|--------------|---------------|-----------|
| `InsuranceActiveCheck` | `insurance_active` | `{insurance_active}` | `data["insurance_active"] is True` |
| `AgeMinimumCheck(minimum)` | `age_minimum_18` | `{age}` | `data["age"] >= minimum` |
| `EligibilityCheck` | `eligible_for_claim` | `{insurance_active, age}` | both conditions |
| `DiagnosisCoverageCheck(categories)` | `diagnosis_in_coverage` | `{disease_category}` | category in set |
| `FraudIndicatorCheck` | `fraud_indicator_absent` | `{fraud_flag}` | `not data.get("fraud_flag")` |

**Critical:** `EligibilityCheck.required_keys()` has ZERO intersection with `ALWAYS_PROTECT`.
This means the eligibility predicate never needs to read raw diagnosis or identity data.
`DiagnosisCoverageCheck` reads `disease_category` (a generalised category like "respiratory"),
not `disease` (the raw diagnosis). This is intentional for privacy.

**Factory:** `get_predicate(statement: str) → PredicateBase` — raises `UnknownStatementError` on
unknown input. `registered_statements() → frozenset[str]` for introspection.

---

### `acso/crypto/zkp/statement_map.py`

**Purpose:** Internal mapping from task name to ZKP statements. Resolves BLOCKER 07 for ZKP path.

**Why this exists:** In v1, `ACSOrchestrationEngine.process()` accepted `zkp_statements` from the
caller. The requesting agent controlled which predicates were evaluated. This was removed. Now the
mapping is a compile-time constant that the orchestrator looks up based on `task`.

```python
_MAP = {
    "eligibility_check":       ["eligible_for_claim", "insurance_active"],
    "claim_verification":      ["insurance_active"],
    "treatment_authorisation": ["insurance_active", "diagnosis_in_coverage"],
    "fraud_investigation":     ["fraud_indicator_absent", "insurance_active"],
}
```

No runtime override is possible. Agents cannot influence this mapping.

---

### `acso/crypto/zkp/protocol.py`

**Purpose:** ZKP prover. Core of BLOCKER 01 resolution.

**Construction:** One instance per session. `prover_key` = `secrets.token_bytes(32)`, generated
once at `__init__`, never transmitted, never in any proof field. `signing_key` = HKDF-SHA-256
of `prover_key`, given to verifier out-of-band via `get_verification_key()`.

**HKDF (stdlib only, RFC 5869 single-block):**
```python
PRK = HMAC-SHA-256(salt=b"acso-zkp-salt-v2", msg=prover_key)
signing_key = HMAC-SHA-256(PRK, msg=session_id.encode() + b"\x01")[:32]
```

**Proof generation (one proof per `prove()` call):**
```
commitment = SHA-256(nonce | prover_key.hex() | statement | json(result))
challenge  = SHA-256(commitment | statement | nonce)
response   = HMAC-SHA-256(signing_key, challenge | statement | json(result))
```

Separator `"|"` is used in all multi-part joins. Internal helpers `_sha256_hex(*parts)` and
`_hmac_sha256_hex(key, *parts)` join with `"|".join(parts)`.

**Why `result` is in the HMAC response:**
During development, a test (`test_tampered_result_fails`) revealed that without `result` in the
HMAC input, an adversary could flip `proof.result` (True→False) and the verifier would accept it.
This is because the verifier cannot reconstruct the commitment (which binds result to the secret
`prover_key`). Including `result` in the HMAC response allows the verifier to detect tampering
using only the `verification_key`. Both `protocol.py` and `verifier.py` must include
`json.dumps(result)` as the third HMAC input. If you modify either, the other must be updated too.

**Warning:** The module docstring at the top of `protocol.py` says
`response = HMAC-SHA-256(signing_key, (challenge | statement).encode())` — this is STALE. The
code is correct (includes `result_json`). Only the docstring is wrong.

---

### `acso/crypto/zkp/verifier.py`

**Purpose:** ZKP verifier. Implements the 9-step verification algorithm.

**Construction:** One instance per session. Receives `verification_key` (= signing_key from prover)
at `__init__`. Maintains `_used_proof_nonces: set[str]` in memory.

**9-step algorithm:**
1. Validate field lengths (commitment=64, challenge=64, response=64, nonce=32 hex)
2. Check nonce not in `_used_proof_nonces` → raise `ReplayDetected` if reused
3. Reconstruct `expected_challenge = SHA-256(proof.commitment | proof.statement | proof.nonce)`
4. Assert `proof.challenge == expected_challenge` → return `(valid=False, reason="challenge_mismatch")` on failure
5. Compute `expected_response = HMAC-SHA-256(verification_key, proof.challenge | proof.statement | json(proof.result))`
6. `hmac.compare_digest(proof.response, expected_response)` — constant-time
7. Return `(valid=False, reason="response_mismatch")` on mismatch
8. Record nonce in `_used_proof_nonces`
9. Return `(valid=True)`

**Important:** `ReplayDetected` is **raised** (step 2), not returned. The orchestrator pipeline
handles replay as a security event (trust mutation, audit record) differently from a failed proof
(which is logged and returned to caller). Do not change this to a return.

**Step 4 is not constant-time.** This is acceptable: the challenge is derived from public fields
in the proof; knowing whether it matches reveals nothing about the secret key. Only step 6 must be
constant-time (it compares HMAC values).

---

## Architecture: The Full v2 Pipeline

*Note: Steps 3–12 below are the Phase 3 orchestration work that is NOT YET WRITTEN. This
documents the intended architecture.*

```
1. Agent calls: orchestrator.process(agent_request, raw_data)

2. Stage 01 — Validate:
   Check protocol_version == "acso-v2"
   Check required fields in AgentRequest
   Check target_id is registered

3. Stage 02 — Initial risk analysis:
   RiskAnalyzer.analyze(request, data_keys, trust=PROVISIONAL)
   → base_score from task_base_scores YAML
   + attribute_modifier for each key in SENSITIVE_FOR_RISK
   + trust_tier_modifier[PROVISIONAL]
   → RiskScore(level, numeric)

4. Stage 03 — Trust resolution:
   TrustEngine.tier_for(requester_id)
   → Re-run risk with actual trust tier
   → OrchestratorContext.trust_tier = resolved_tier

5. Stage 04 — Policy evaluation:
   PolicyEngine.evaluate(context)
   → Load regulation policy (e.g. hipaa.yaml)
   → Load domain policy (e.g. medical.yaml)
   → Check forbidden_attributes, max_risk_allowed, requires_consent
   → If BLOCKED: emit audit event, raise PipelineAborted

6. Stage 05 — Strategy selection:
   StrategySelector.select(risk_level, trust_tier, domain)
   → Look up 5×5 risk×trust table from strategy_config.yaml
   → Apply domain minimum floor
   → Return Strategy enum value

7. Stage 06 — Apply security:
   ZKP:   statements = ZKPTaskStatementMapper.statements_for(task)
          for each statement: proof = ZKPProtocol.prove(stmt, raw_data, nonce)
   SD:    SDEngine.disclose(raw_data, task, requester, issuer, subject_id)
   DP:    DPSanitizer.sanitize(raw_data, field_policies)
   PLAIN: raw_data (only non-sensitive fields allowed through)

8. Stage 07 — Budget deduction (DP only):
   PrivacyBudgetLedger.deduct(subject_id, transaction_epsilon)

9. Stage 08 — Build ACSOMessage:
   ACSOMessage(transaction_id, nonce, timestamp, ..., security_mode, payload, proof)

10. Stage 09 — Seal HMAC:
    MessageIntegrityLayer.seal(message, session_key)
    → HMAC-SHA-256(canonical_bytes of fields 1–11)
    → Returns new frozen ACSOMessage with hmac_tag populated

11. Stage 10 — Consume nonce:
    NonceManager.consume(nonce, timestamp_iso)

12. Stage 11 — Audit record:
    AuditEngine.record_dispatch(context, message)

13. Stage 12 — Return ACSOMessage to caller
```

**On the receiving end (InsuranceAgent):**
1. `MessageIntegrityLayer.verify(message, session_key)` — fails if `security_mode` was tampered
2. Route by `message.security_mode`:
   - ZKP: `ZKPVerifier.verify(proof)` → `ZKPVerificationResult`
   - SD: `SDVerifier.verify(presentation)` → `SDVerificationResult`
   - DP: trust the sanitized payload (no further verification)
   - PLAIN: trust the payload
3. Return `VerificationOutcome(eligible, mode, verified, raw_data_seen=False)`

The hospital agent's raw patient data NEVER appears in the ACSOMessage payload.

---

## Trust Model

Five trust tiers:
```
VERIFIED    ≥ 0.85   — fully established trust; minimal overhead
ESTABLISHED ≥ 0.65   — strong trust; may get lighter-weight proofs
PROVISIONAL ≥ 0.40   — DEFAULT for unknown agents
RESTRICTED  ≥ 0.20   — degraded trust; forced to ZKP or BLOCKED
UNTRUSTED   < 0.20   — BLOCKED regardless of domain policy
```

Trust is maintained by `TrustEngine` (not yet written). Trust scores update based on:
- Proof outcomes (verified → positive mutation)
- Policy violations (negative mutation)
- Time decay
- Anomaly signals

**Critical:** Agents cannot declare their own trust. No field in `AgentRequest` influences the
trust score computation. In v1, `context.get("trusted", True)` let agents self-certify.

---

## Cryptographic Flow

### ZKP (implemented)

```
Prover side:
  prover_key ────────────── HKDF ──────────────── signing_key (shared with verifier)
  prover_key + nonce + statement + result → SHA-256 → commitment
  commitment + statement + nonce → SHA-256 → challenge
  signing_key + challenge + statement + result → HMAC-SHA-256 → response

  ZKPProof = { statement, result, commitment, challenge, response, nonce }

Verifier side (has: signing_key=verification_key, ZKPProof):
  1. commitment + statement + nonce → SHA-256 → expected_challenge
  2. Compare proof.challenge == expected_challenge
  3. verification_key + challenge + statement + result → HMAC → expected_response
  4. hmac.compare_digest(proof.response, expected_response)
```

The prover_key is NEVER sent. An adversary who intercepts the proof cannot reconstruct it.
The result (boolean) IS revealed to the verifier — this is not a true zero-knowledge protocol,
it is an "authenticated claim" protocol. Acceptable for research prototype.

### Selective Disclosure (implemented — BLOCKER 02 resolved)

```
Engine (for each disclosed attribute):
  salt = secrets.token_hex(16)          # 32 hex chars, CSPRNG, per-attribute
  commitment = SHA-256(salt.encode() + b"|" + key.encode() + b"|" + canonical_json(value).encode())
  attribute_proofs[key] = OpeningProof(commitment=commitment, salt=salt,
                                        attribute_key=key, vc_id=..., issuer=...)

Three-layer filtering (in order):
  1. key in SensitiveAttributeRegistry.ALWAYS_PROTECT → ALWAYS_PROTECTED
  2. key in domain_policy.forbidden_attributes → POLICY_FORBIDDEN
  3. key not in disclosure_schema.get(task, all_keys) → NOT_IN_SCHEMA

Verifier (for each attribute in presentation.disclosed_attributes):
  opening = presentation.attribute_proofs[key]          # OpeningProof
  expected = SHA-256(opening.salt.encode() + b"|" + key.encode() + b"|" + canonical_json(value).encode())
  hmac.compare_digest(opening.commitment, expected)      # constant-time comparison
```

**Why attribute_key is in the pre-image:** Prevents attribute-swapping attacks — a proof for `age=35`
cannot be substituted as proof for `insurance_active=35`. Test U-SDV-15 verifies this property.

v1 NEVER transmitted the salt. v1 hardcoded `"verifiable": True`. Both are fixed in v2.
See `acso/crypto/selective_disclosure/` for the full implementation (141/141 tests passing).

### DP (NOT YET IMPLEMENTED — see BLOCKER 03)

Mechanisms:
- `LaplaceMechanism(epsilon, sensitivity, clip_range)`: Inverse CDF via `RandomnessSource`
- `RandomizedResponseMechanism(epsilon)`: Exponential weighting for booleans
- `ExponentialMechanism(epsilon, candidates, utility_fn)`: For categorical fields
- `GeometricMechanism(epsilon)`: For discrete integer fields

Budget ledger uses sequential composition: `total_consumed = Σ εᵢ` (not product).

### HMAC Transport Integrity (NOT YET IMPLEMENTED — see BLOCKER 09)

```
canonical = b"|".join([
    tx_id, nonce, timestamp, protocol_version,
    requester_id, target_id, task, domain,
    security_mode,  # ← this prevents downgrade attacks
    json(secured_payload, sort_keys=True),
    json(proof, sort_keys=True),
])
hmac_tag = HMAC-SHA-256(session_key, canonical).hexdigest()
```

`audit_metadata` and `hmac_tag` itself are NOT covered.

---

## Every Important Class

### `SensitiveAttributeRegistry` (acso/core/registry.py)

**Purpose:** Single source for all sensitive attribute sets.  
**Constructor:** Not instantiated; all attributes are class-level frozensets.  
**Important:** Has `__init_subclass__` guard — cannot be subclassed.  
**Status:** ✅ Complete.

---

### `ACSOMessage` (acso/message/format.py)

**Purpose:** Frozen dataclass wire format for v2 messages.  
**Constructor:** All 13 fields including defaults. `__post_init__` validates `transaction_id`,
`nonce`, `timestamp_iso`, `protocol_version`.  
**Key methods:**
- `message_id` (property): `SHA-256(tx_id + ":" + nonce + ":" + timestamp)[:32]`
- `canonical_payload_bytes()`: For integrity layer use (fields 10-11 serialised)  
**Status:** ✅ Complete. `hmac_tag` is empty until `MessageIntegrityLayer` (not yet written) seals it.

---

### `AgentRequest` (acso/message/format.py)

**Purpose:** Input from an agent to the orchestrator.  
**Fields:** `requester_id`, `target_id`, `task`, `domain`, `context: dict`.  
**Removed vs v1:** `sensitivity_hint`, `zkp_statements`.  
**Status:** ✅ Complete.

---

### `CryptographicRandomnessSource` (acso/privacy/randomness.py)

**Purpose:** CSPRNG-backed `RandomnessSource`. Default for all production code.  
**Constructor:** No arguments.  
**Methods:** `uniform(lo, hi)`, `float01()`, `choice(population, weights)`.  
**Status:** ✅ Complete.

---

### `SeededRandomnessSource` (acso/privacy/randomness.py)

**Purpose:** Deterministic randomness for research/benchmark reproducibility.  
**Constructor:** `SeededRandomnessSource(seed, *, _research_mode_override=False)`  
**Guard:** Raises `RuntimeError` if `_research_mode_override` is not `True`.  
**Status:** ✅ Complete (temporary flag; replace with YAML config in Phase 5).  
**TODO:** Read `configs/experiments/seed.yaml` instead of accepting flag.

---

### `ZKPProof` (acso/crypto/zkp/types.py)

**Purpose:** Frozen proof record. Validated at construction.  
**`__post_init__`:** Checks commitment=64, challenge=64, response=64, nonce=32 hex chars.  
**Serialisation:** `to_dict() → dict`, `from_dict(d) → ZKPProof`.  
**Status:** ✅ Complete.

---

### `ZKPVerificationResult` (acso/crypto/zkp/types.py)

**Purpose:** Verifier output.  
**Fields:** `valid: bool`, `statement: str`, `result: bool | None`, `reason: str | None`.  
**`reason` values:** `None` (success), `"invalid_field_lengths"`, `"challenge_mismatch"`, `"response_mismatch"`.  
**Status:** ✅ Complete.

---

### `ZKPProtocol` (acso/crypto/zkp/protocol.py)

**Purpose:** ZKP prover. One instance per session.  
**Constructor:** `ZKPProtocol(session_id: str, randomness: RandomnessSource)`.  
**Methods:**
- `prove(statement, working_data, nonce) → ZKPProof`
- `get_verification_key() → bytes`  
**Private key material:** `_prover_key` (never leaves the object), `_signing_key` (shared via `get_verification_key()`).  
**Status:** ✅ Complete.

---

### `ZKPVerifier` (acso/crypto/zkp/verifier.py)

**Purpose:** ZKP verifier. One instance per session.  
**Constructor:** `ZKPVerifier(verification_key: bytes)` — must be exactly 32 bytes.  
**Methods:**
- `verify(proof: ZKPProof) → ZKPVerificationResult` — raises `ReplayDetected` on replay
- `nonces_consumed() → int` — diagnostic  
**State:** `_used_proof_nonces: set[str]` — in-memory, session-scoped.  
**Status:** ✅ Complete.

---

### `PredicateBase` and subclasses (acso/crypto/zkp/predicates.py)

**Purpose:** Evaluable predicate objects for ZKP claims.  
**ABC methods:** `evaluate(data: dict) → bool`, `required_keys() → frozenset[str]`.  
**Subclasses:** `InsuranceActiveCheck`, `AgeMinimumCheck`, `EligibilityCheck`,
`DiagnosisCoverageCheck`, `FraudIndicatorCheck`.  
**Status:** ✅ Complete.

---

### `ZKPTaskStatementMapper` (acso/crypto/zkp/statement_map.py)

**Purpose:** Internal task→statements mapping.  
**Constructor:** `ZKPTaskStatementMapper()`.  
**Methods:** `statements_for(task: str) → list[str]` — raises `UnknownTaskError` on unknown task.  
**Compile-time constant:** No runtime override possible. Agents cannot influence statement selection.  
**Status:** ✅ Complete.

---

### `SelectiveDisclosureEngine` (acso/crypto/selective_disclosure/engine.py)

**Purpose:** SD engine. Stateless and reusable.  
**Constructor:** `SelectiveDisclosureEngine(domain_policy: SimpleDomainPolicy)`  
**Methods:** `disclose(data, task, requester, issuer, subject_id) → SDPresentation`  
**Filtering:** Three layers — ALWAYS_PROTECT → POLICY_FORBIDDEN → NOT_IN_SCHEMA  
**Per-attribute:** `generate_salt()` (32 hex CSPRNG) + `compute_commitment(salt, key, value)` (64 hex SHA-256)  
**Status:** ✅ Complete. 21/21 engine tests passing.

---

### `SDVerifier` (acso/crypto/selective_disclosure/verifier.py)

**Purpose:** SD verifier. Stateless.  
**Methods:** `verify(presentation: SDPresentation) → SDVerificationResult`, `verify_single(key, value, opening) → bool`  
**Algorithm:** For each disclosed attr — check proof exists → check salt len==32 → `verify_commitment()` with constant-time compare  
**Result:** `verified = len(invalid_attrs)==0 and len(missing_proofs)==0`  
**Status:** ✅ Complete. 23/23 verifier tests passing (including 3 integration tests).

---

### `OpeningProof` and `SDPresentation` (acso/crypto/selective_disclosure/types.py)

**`OpeningProof`** (frozen): `commitment` (64 hex), `salt` (32 hex), `attribute_key`, `vc_id`, `issuer`, `presentation_version="acso-sd-v2"`. `__post_init__` validates lengths.  
**`SDPresentation`** (frozen): `presentation_type`, `vc_id`, `issuer`, `requester`, `task`, `disclosed_attributes`, `redacted_keys`, `redaction_reasons`, `attribute_proofs`, `issued_at`, `presentation_version`. Has `to_dict()`/`from_dict()`, `disclosed_count` and `redacted_count` properties.  
**Status:** ✅ Complete. 15/15 type tests passing.

---

### `generate_salt`, `compute_commitment`, `verify_commitment` (acso/crypto/selective_disclosure/commitment.py)

**`generate_salt()`** → `secrets.token_hex(16)` — 32 hex chars, 128-bit CSPRNG  
**`compute_commitment(salt, key, value)`** → SHA-256(salt|key|canonical_json(value)), 64 hex. Raises `ValueError` if salt≠32 chars or key empty.  
**`verify_commitment(commitment, salt, key, value)`** → `hmac.compare_digest` constant-time boolean  
**Status:** ✅ Complete. 21/21 commitment tests passing.

---

### Classes NOT YET WRITTEN (Phase 1 remaining)

**`MessageIntegrityLayer`** (`acso/transport/integrity.py`):  
`seal(message, session_key) → ACSOMessage`. `verify(message, session_key) → IntegrityResult`.
HMAC over 11 canonical fields including `security_mode`.

**`NonceManager`** (`acso/transport/nonce.py`):  
`consume(nonce, timestamp_iso)` — clock-skew check ±300s, duplicate check. `generate() → str`.

---

## Important Config Files

**None exist yet.** All 13 config files are scheduled for Phase 3. When created, they will be in:

```
configs/
├── policies/
│   ├── regulations/
│   │   └── hipaa.yaml          max_risk_allowed: 85, forbidden: [disease, ssn, ...]
│   └── domains/
│       ├── medical.yaml         max_risk_allowed: 75, min_strategy: SD
│       ├── financial.yaml
│       ├── legal.yaml           max_risk_allowed: 70
│       ├── generic.yaml
│       └── generic_insurance.yaml
├── risk_config.yaml             task_base_scores, attribute_modifiers, thresholds
├── strategy_config.yaml         5×5 risk×trust table
├── epsilon_config.yaml          per-field DP mechanism, epsilon, sensitivity
├── trust_config.yaml            tier thresholds, decay, score mutations
├── audit_config.yaml            genesis_hash, output_path
├── replay_config.yaml           skew_window_seconds
└── experiments/
    └── seed.yaml                master_seed, research_mode flag
```

**Policy hierarchy rule:** Child policy values may only TIGHTEN parent thresholds. A medical domain
policy cannot set `max_risk_allowed: 95` if the HIPAA regulation sets `max_risk_allowed: 85`.
`PolicyHierarchyViolation` is raised at load time if this is violated.

---

## Existing Tests

### `tests/conftest.py`

Shared fixtures:
- `randomness` — `CryptographicRandomnessSource` (function scope)
- `session_id` — `"test-session-{token_hex(8)}"` (function scope, unique per test)
- `zkp_protocol` — `ZKPProtocol(session_id, randomness)` (function scope — CRITICAL: must be
  function scope because `_used_proof_nonces` accumulates state)
- `zkp_verifier` — `ZKPVerifier(zkp_protocol.get_verification_key())` (function scope)
- `fresh_nonce` — `secrets.token_hex(16)` (function scope)
- `FULL_PATIENT_RECORD` — dict with all patient fields including all sensitive ones
- `MINIMAL_PATIENT_RECORD` — `{insurance_active: True, age: 30, disease_category: "respiratory", fraud_flag: False}`

### `tests/unit/crypto/test_zkp_protocol.py` (19 tests)

| Test | What it verifies |
|------|-----------------|
| `test_commitment_is_deterministic` | Same inputs → same commitment |
| `test_nonce_changes_commitment` | Different nonce → different commitment |
| `test_commitment_is_sha256_hex` | Length=64, hex chars only |
| `test_challenge_derivation` | Matches `SHA-256(commitment|statement|nonce)` |
| `test_response_is_hmac_sha256` | Length=64, hex chars only |
| `test_proof_contains_all_fields` | All ZKPProof fields present |
| `test_prover_key_not_in_proof` | `_prover_key.hex()` not in any proof field string |
| `test_statement_sensitivity` | Different statement → different all-fields |
| `test_false_result_proof_structure` | result=False proof still generates valid structure |
| `test_unknown_statement_raises` | `UnknownStatementError` for unknown statement |
| `test_insufficient_data_raises` | `InsufficientDataError` for missing keys |
| `test_short_nonce_raises` | `ValueError` for nonce ≠ 32 hex chars |
| `test_sensitive_values_not_in_proof` | disease/ssn/name etc. not in proof strings |
| `test_proof_serialisation_roundtrip` | `to_dict()` → `from_dict()` round-trips |
| `test_proof_version_field` | `proof_version == "acso-zkp-v2"` |
| `test_get_verification_key_returns_32_bytes` | Key length check |
| `test_two_protocols_different_keys` | Different instances → different signing keys |
| `test_sequential_proofs_different_nonces` | Each proof has unique nonce if caller uses fresh |
| `test_session_id_scopes_signing_key` | Same prover_key + different session_id → different signing_key |

### `tests/unit/crypto/test_zkp_verifier.py` (12 tests)

| Test | What it verifies |
|------|-----------------|
| `test_valid_proof_verifies_true` | U-VER-01: clean path |
| `test_tampered_commitment_fails` | U-VER-02: `challenge_mismatch` |
| `test_tampered_response_fails` | U-VER-03: `response_mismatch` |
| `test_tampered_result_fails` | U-VER-04: `challenge_mismatch` or `response_mismatch` |
| `test_wrong_statement_fails` | U-VER-05 |
| `test_replay_detection_raises` | U-VER-06: `ReplayDetected` |
| `test_wrong_verification_key_fails` | U-VER-07: `response_mismatch` |
| `test_nonce_consumed_after_verify` | U-VER-08: nonce in `_used_proof_nonces` |
| `test_forged_response_without_signing_key_fails` | U-VER-09: `response_mismatch` |
| `test_invalid_field_length_rejected` | Field length validation |
| `test_verify_false_result_proof` | result=False proofs verify correctly |
| `test_multiple_independent_proofs_verify` | 5 sequential proofs, all pass |

### `tests/unit/crypto/test_zkp_predicates.py` (17 tests)

Covers all 5 predicate classes, boundary conditions (age=18), custom DiagnosisCoverage categories,
factory error handling, and the critical constraint that `EligibilityCheck.required_keys()` has
zero intersection with `SensitiveAttributeRegistry.ALWAYS_PROTECT`.

### `tests/unit/crypto/test_sd_types.py` (15 tests — T-SD-TYPE-01 through 15)

OpeningProof construction and validation (commitment=64 hex, salt=32 hex, short/wrong values rejected),
round-trip serialization via `to_dict()`/`from_dict()`. SDPresentation defaults, round-trip,
`disclosed_count`/`redacted_count` properties.

### `tests/unit/crypto/test_sd_commitment.py` (21 tests — T-SD-COM-01 through 17 + cross-type)

Salt length, uniqueness (100 calls), canonical JSON determinism (dict key sorting), commitment
determinism and independence per salt/key/value, 64-hex output, error rejection (short salt, empty key),
verify_commitment for correct/wrong value/salt/key/malformed. Cross-type: bool vs int, None, list, float.

### `tests/unit/crypto/test_sd_engine.py` (21 tests — U-SD-01 through 21)

Salt present in each proof (U-SD-01), disease never disclosed (U-SD-02), all ALWAYS_PROTECT absent
(U-SD-03), forbidden_attributes respected (U-SD-04), schema restriction (U-SD-05), redaction reasons
populated (U-SD-06), no schema→all non-sensitive disclosed (U-SD-07), proof keys match attribute
keys (U-SD-08 through 21): unique salts, UUID format, per-call variance, empty credential, issuer
binding, raises on empty task/requester, issued_at timestamp.

### `tests/unit/crypto/test_sd_verifier.py` (23 tests — U-SDV-01 through 20 + 3 integration)

Valid presentation verifies (U-SDV-01), tampered value→invalid_attrs (U-SDV-02), tampered
salt→invalid_attrs (U-SDV-03), missing proof→missing_proofs (U-SDV-04), no hardcoded
`"verifiable": True` in source (U-SDV-05 — uses `inspect.getsource`), empty presentation
vacuously valid (U-SDV-06), multi-attr, one tampered (U-SDV-07–09), malformed salt (U-SDV-10),
verify_single (U-SDV-11–12), stateless (U-SDV-13), key binding — attribute_key in pre-image
prevents swapping (U-SDV-14–15), value types (U-SDV-16–20). Integration: engine→verifier
round-trip, post-transmission tampering detected, schema-restricted round-trip.

### `tests/adversarial/test_forged_proofs.py` (7 tests)

| Test | Attack scenario |
|------|----------------|
| `test_a_for_01_forge_response_with_public_nonce_as_key` | HMAC with nonce as key (no signing_key) |
| `test_a_for_02_flip_result_recompute_challenge_fails` | False→True flip + fake prover_key |
| `test_a_for_03_statement_substitution_fails` | Copy insurance_active proof, claim as eligible_for_claim |
| `test_a_for_04_random_response_fails` | Random 64-hex response |
| `test_a_for_05_commitment_forgery_without_prover_key` | Internally consistent fake proof with wrong prover_key |
| `test_replay_of_valid_proof_raises` | Submit same valid proof twice |

### Missing test files

```
tests/unit/transport/test_integrity.py    ← U-INT-01 through U-INT-07
tests/unit/transport/test_nonce_manager.py ← U-NON-01 through U-NON-06
tests/adversarial/test_downgrade_attacks.py ← A-DWN-01 through A-DWN-05
tests/adversarial/test_replay_attacks.py  ← A-REP-01 through A-REP-04
tests/adversarial/test_malformed_messages.py ← A-MAL-01 through A-MAL-06
tests/unit/privacy/test_mechanisms.py     ← Phase 2
tests/unit/privacy/test_ledger.py         ← Phase 2
tests/integration/test_zkp_pipeline.py    ← Phase 3
tests/benchmarks/test_latency_per_mode.py ← Phase 5
```

---

## Design Decisions

### D1: stdlib-only cryptography

**Decision:** No `pycryptodome`, no `cryptography` package. All operations use `hashlib`, `hmac`,
`secrets`, `random`.  
**Why:** Stated at project inception as a hard research constraint. The goal is to demonstrate
protocol logic, not production-grade cryptographic implementation. Reviewers can verify the
protocol without trusting third-party library correctness.

### D2: Removed `sensitivity_hint` and `zkp_statements`

**Decision:** Both fields removed from `AgentRequest` v2.  
**Why:** These are BLOCKER 07. If an agent can shift its own risk score (via `sensitivity_hint`)
or choose its own proof statements (via `zkp_statements`), the security guarantee disappears.
The research claim requires that the orchestrator is in control.

### D3: `SecurityMode(str, Enum)`

**Decision:** `SecurityMode` inherits from both `str` and `Enum`.  
**Why:** `SecurityMode.ZKP == "ZKP"` is True. Safe to serialise in JSON as a plain string.
Existing code comparing against string literals still works.

### D4: `result` in HMAC response

**Decision:** The HMAC response input is `(challenge | statement | json(result))`.  
**Why:** Discovered during testing. Without `result` in the HMAC, flipping `proof.result`
(True→False) bypasses verification because the verifier cannot reconstruct the commitment (which
binds result to `prover_key`). The HMAC response provides a second binding of `result` using the
verification_key. This was a runtime discovery, not a design intent from the spec.

### D5: `ReplayDetected` raised not returned

**Decision:** `ZKPVerifier.verify()` raises `ReplayDetected` instead of returning
`ZKPVerificationResult(valid=False, reason="replay")`.  
**Why:** Replay is a security event. The orchestrator pipeline must handle it differently from a
failed proof (trust mutation, audit event, potential agent suspension). If returned as a normal
failure, the pipeline would have to inspect `reason` and branch. Raising makes the control flow
explicit.

### D6: Function-scope fixtures

**Decision:** All fixtures in `conftest.py` are function-scoped.  
**Why:** `ZKPVerifier._used_proof_nonces` is an instance-level set. If a verifier is shared
across tests (session scope), a proof with a given nonce consumed in test A will cause
`ReplayDetected` in test B when the same nonce is reused. This is not a testing error — it is
correct protocol behaviour. But tests need clean verifiers.

### D7: Single-block HKDF

**Decision:** `_hkdf_sha256()` only supports `length <= 32`.  
**Why:** A single expand block from HKDF-SHA-256 produces 32 bytes. This is sufficient for a
256-bit signing key. The full expand loop would require iterating until enough material is
produced. The restriction keeps the implementation simple and auditable.

### D8: Two codebases coexist

**Decision:** v1 files are not deleted during v2 development.  
**Why:** The v1 demo is still runnable and provides a concrete reference for what the system
should do. Deleting v1 before v2 has integration test coverage would leave no runnable prototype.
v1 files should be deleted in Phase 3 once replacement modules are tested.

### D9: `disease` in `ALWAYS_PROTECT`

**Decision:** Added `disease` to `SensitiveAttributeRegistry.ALWAYS_PROTECT`.  
**Why:** In v1, `disease` was missing from `ALWAYS_REDACT` in `selective_disclosure.py`. The
omission meant the disease field could theoretically be disclosed in an SD presentation. For a
medical research prototype targeting HIPAA contexts, this is unacceptable. Every SD engine,
DP sanitizer, and PLAIN-mode filter must respect `ALWAYS_PROTECT`.

---

## Assumptions

1. All predicate evaluations are correct by assumption (soundness is research-level, not
   production-grade ZK soundness).
2. Session keys for HMAC integrity are pre-shared. Key exchange protocol is not in scope.
3. `session_id` values are globally unique UUIDs. Reusing a session_id with the same
   `ZKPProtocol` instance would produce the same `signing_key` for the same `prover_key`.
4. The research prototype runs on a single machine. Distributed session state (nonce storage,
   budget ledger persistence) is out of scope.
5. YAML config files are trusted — no schema validation beyond Python parsing.

---

## Risks

1. **Stale docstring in `protocol.py`**: The module-level docstring at line 26 says
   `response = HMAC(signing_key, (challenge | statement).encode())`. The actual code includes
   `result_json`. A future developer reading only the docstring may implement a verifier that
   doesn't include `result` and spend hours debugging. Fix the docstring.

2. **In-memory nonce sets**: Neither `ZKPVerifier._used_proof_nonces` nor the planned
   `NonceManager` persist across restarts. If the orchestrator restarts, previous nonces are
   forgotten and could be replayed.

3. **No git**: All changes are untracked. A filesystem error could destroy weeks of work.

4. **`PyYAML` not installed**: Any Phase 3 code that loads YAML will fail with an import error
   until `pip install pyyaml` is run.

5. **v1 and v2 naming collision**: `crypto/zkp.py` (v1) and `acso/crypto/zkp/protocol.py` (v2)
   both exist. A developer could accidentally import from v1.

---

## Limitations

1. ZKP result (`True`/`False`) is revealed to the verifier. Not a true zero-knowledge proof.
2. HKDF is single-block only; max derived key length = 32 bytes.
3. No protocol version negotiation in verifier. Proofs from future protocol versions will not be
   rejected — they'll just fail HMAC comparison.
4. DP mechanisms will use stdlib randomness, not hardware entropy. Suitable for research.
5. SD presentations are not signed at the presentation level — only per-attribute hashes.
6. Trust scores are in-memory; no persistence across agent restarts.

---

## Known Issues

1. `verifier.py` line 19 (docstring): `response = HMAC(key, challenge | statement)` — missing
   `json(result)`. Code is correct; docstring is wrong.
2. `test_forged_proofs.py::test_a_for_05` (line 210): forged response computed without
   `json(result)` — inconsistent with current protocol. Test still passes (wrong key causes
   failure regardless), but the test is testing a slightly different attack than intended.
3. No documentation of `message_id` property derivation in `format.py` inline comments.

---

## Future Improvements

1. Implement persistent nonce storage (Redis or SQLite) for cross-restart replay protection.
2. Add `proof_version` check to `ZKPVerifier` for protocol negotiation.
3. Extend HKDF to multi-block for longer derived keys.
4. Replace `_research_mode_override` flag with YAML config check.
5. Add `mypy` and enforce type checking in CI.
6. Initialise git and set up GitHub Actions CI.
7. Add `SchemaValidator` for YAML config loading in Phase 3.
8. Implement distributed session state for multi-machine deployments.

---

## How to Continue Development

### Completed: Selective Disclosure (BLOCKER 02 resolved)

The SD subsystem is complete. Run `python -m pytest --tb=short` to confirm 141/141 pass.

Files created: `acso/crypto/selective_disclosure/__init__.py`, `types.py`, `commitment.py`,
`engine.py`, `verifier.py`. Tests: `tests/unit/crypto/test_sd_types.py` (15),
`test_sd_commitment.py` (21), `test_sd_engine.py` (21), `test_sd_verifier.py` (23).

Key fix: salt is now transmitted inside `OpeningProof.salt` so the verifier can recompute the
commitment. The attribute key is bound in the pre-image to prevent attribute-swapping attacks.
The verifier docstring was carefully checked to ensure `"verifiable": True` does not appear
(test U-SDV-05 uses `inspect.getsource` to enforce this).

### Immediate task: Transport Integrity (BLOCKER 09)

Create `acso/transport/integrity.py`:
```python
class MessageIntegrityLayer:
    @staticmethod
    def canonical_bytes(message: ACSOMessage) -> bytes:
        # Join fields 1-11 with b"|"
        # Include security_mode (field 9) to prevent mode-downgrade
        
    @staticmethod
    def seal(message: ACSOMessage, session_key: bytes) -> ACSOMessage:
        # Compute HMAC-SHA-256(session_key, canonical_bytes(message))
        # Return dataclasses.replace(message, hmac_tag=computed_tag)
        
    @staticmethod
    def verify(message: ACSOMessage, session_key: bytes) -> IntegrityResult:
        # Recompute HMAC, compare with message.hmac_tag
```

See `docs/NEXT_STEPS.md` for full task specifications.
