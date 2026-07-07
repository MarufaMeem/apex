# ACSO-A2A — Project Status

**Last updated:** 2026-07-01 (Selective Disclosure subsystem complete)  
**Python:** 3.12.10 · **Platform:** Windows 11 · **Git:** not initialised  
**Test suite:** 141/141 passing (0 failures, 0 skips)

---

## Project Overview

ACSO-A2A (Adaptive Cryptographic Security Orchestration for Agent-to-Agent) is a research prototype
middleware that autonomously selects the appropriate security strategy — Zero-Knowledge Proof (ZKP),
Selective Disclosure (SD), Differential Privacy (DP), or PLAIN — based on multi-factor risk
assessment, agent trust tier, and YAML-driven domain policy.

**Research target:** IEEE TDSC / IEEE TIFS / ACM CCS / NDSS / USENIX Security

**Core claim:** The orchestrator chooses security strategy without the requesting agent specifying
or influencing that choice. Agents cannot declare their own trust level or required proof type.

### Architecture overview

```
HospitalAgent  →  SecurityOrchestrator  →  InsuranceAgent
                       │
           ┌───────────┼────────────────┐
      RiskAnalyzer  TrustEngine  PolicyEngine
           │
      StrategySelector
           │
    ┌──────┴──────────────┐
  ZKPProtocol   SDEngine   DPSanitizer
    + Verifier  + Verifier  + Ledger
```

The orchestrator pipeline has 12 stages: validate → risk score → trust tier → policy evaluation →
strategy selection → apply security → budget deduction → build message → seal HMAC → consume nonce
→ audit record → return.

### Current repository state

Three non-interacting codebases coexist in the same directory:

- **`acso/`** — v2 package (in progress). Properly typed, layered, dependency-injected.
- **`agent/`, `crypto/`, `demo/`, `orchestration/`, `protocol/`** — v1 prototype (untouched).
  Runnable end-to-end demo. Defective (see Known Bugs).
- **`webapp/`** — FastAPI backend + React/TypeScript frontend. Foundation complete. All 15 subsystem
  pages, auth, dashboard, dark mode, API client, in-memory repository, audit engine, stub services.

There is no git repository. Run `git init && git add -A && git commit -m "v2-phase1-zkp"` immediately.

### Important dependencies

| Package | Version | Role |
|---------|---------|------|
| Python stdlib (`hashlib`, `hmac`, `secrets`, `random`, `json`) | 3.12 | All cryptography |
| `pytest` | 9.1.1 | Test runner |
| `PyYAML` | **not installed yet** | Required for Phase 3 config loading |

**No external cryptography libraries.** This is a hard project constraint.

---

## Repository Statistics

| Area | Files | LOC (est.) |
|------|-------|-----|
| v1 prototype (flat packages) | 17 | 1,481 |
| v2 `acso/` package | 20 | ~1,650 |
| `tests/` | 13 | ~1,450 |
| `webapp/backend/` | ~30 | ~1,800 |
| `webapp/frontend/src/` | 38 | ~2,200 |
| **Total** | **~109** | **~7,379** |

| Category | Count |
|----------|-------|
| Python source files | ~76 |
| TypeScript/TSX source files | 38 |
| YAML config files | 0 (none created yet) |
| Documentation files | 5 |
| Test files | 13 |
| Tests implemented | 141 |
| Tests passing | 141 |
| Tests failing | 0 |

---

## Current Progress

```
Phase 0 — v1 Baseline
██████████ 100%   Prototype complete, defects documented

Phase 1 — Cryptographic Fixes
███████░░░  65%   ZKP done; SD done; transport integrity missing

Phase 2 — Differential Privacy
░░░░░░░░░░   0%   Not started

Phase 3 — Orchestration
░░░░░░░░░░   0%   Not started

Phase 4 — Unified Audit
░░░░░░░░░░   0%   Not started

Phase 5 — Experimental Framework
░░░░░░░░░░   0%   Not started

Phase 6 — Integration & E2E
░░░░░░░░░░   0%   Not started

Phase 7 — Publication Prep
░░░░░░░░░░   0%   Not started

─────────────────────────────────
Overall: ~25% of total roadmap
```

**Webapp subsystem:**

```
Backend API foundation      ██████████ 100%   FastAPI + all routes + models + stubs
Frontend foundation         ██████████ 100%   React 18 + all 15 pages + components
Auth (mock only)            ██████████ 100%   In-memory, dev mode only
Audit engine                ██████████ 100%   Hash-chained, tamper-evident
In-memory repository        ██████████ 100%   Generic, all entity types
ZKP integration             ░░░░░░░░░░   0%   Stub raises HTTP 501
Selective Disclosure API    ░░░░░░░░░░   0%   Needs SD subsystem (BLOCKER 02)
DP mechanisms               ░░░░░░░░░░   0%   Stub raises HTTP 501
Trust score mutation        ░░░░░░░░░░   0%   Stub raises HTTP 501
Policy evaluation           ░░░░░░░░░░   0%   Stub raises HTTP 501
Persistent storage          ░░░░░░░░░░   0%   Phase 5
```

**Subsystem detail:**

```
Exception hierarchy        ██████████ 100%
Sensitive attr registry    ██████████ 100%
ACSOMessage v2 format      ██████████ 100%
Randomness abstraction     ██████████ 100%
ZKP types                  ██████████ 100%
ZKP predicates             ██████████ 100%
ZKP statement mapper       ██████████ 100%
ZKP prover (protocol)      ██████████ 100%
ZKP verifier               ██████████ 100%
ZKP test coverage          █████████░  90%

Selective Disclosure       ██████████ 100%
Transport integrity (HMAC) ░░░░░░░░░░   0%
Nonce manager              ░░░░░░░░░░   0%
DP mechanisms              ░░░░░░░░░░   0%
DP budget ledger           ░░░░░░░░░░   0%
DP field policies          ░░░░░░░░░░   0%
Risk analyzer v2           ░░░░░░░░░░   0%
Trust engine               ░░░░░░░░░░   0%
Strategy selector v2       ░░░░░░░░░░   0%
Policy loader              ░░░░░░░░░░   0%
Pipeline / orchestrator    ░░░░░░░░░░   0%
Audit system               ░░░░░░░░░░   0%
Demo replacement           ░░░░░░░░░░   0%
YAML configs               ░░░░░░░░░░   0%

Publication readiness      ██░░░░░░░░  15%
```

---

## Completed Features

### 1. Exception Hierarchy (`acso/core/exceptions.py`)

**What it does:** Central definition of all 15 custom exception classes. Every module imports from
here, preventing circular imports and ensuring consistent error handling.

**Files:** `acso/core/exceptions.py`

**Key classes:**
- `ACSORootError` — base for all ACSO exceptions
- `ReplayDetected(nonce)` — raised (not returned) on proof nonce reuse
- `BudgetExhausted(subject_id, consumed, ceiling)` — raised before DP deduction
- `InsufficientDataError(required_keys)` — raised when predicate data is incomplete
- `PolicyHierarchyViolation` — child policy loosens parent threshold
- `IntegrityCheckFailed`, `PipelineAborted`, `AgentNotRegistered`, etc.

**Status:** ✅ Complete. No remaining work.

---

### 2. Sensitive Attribute Registry (`acso/core/registry.py`)

**What it does:** Replaces four inconsistent inline `SENSITIVE_ATTRIBUTES` dicts from v1 with a
single canonical frozenset source. `ALWAYS_PROTECT` now includes `disease` (was missing in v1's
`ALWAYS_REDACT`). Classes are immutable and cannot be subclassed.

**Files:** `acso/core/registry.py`

**Key constants:**
- `SensitiveAttributeRegistry.ALWAYS_PROTECT` — 8 attributes (disease, diagnosis, ssn, name, etc.)
- `SENSITIVE_FOR_RISK` — superset including insurance/policy identifiers
- `FINANCIAL_IDENTIFIERS` — policy_number, credit_score, etc.

**Status:** ✅ Complete. No remaining work.

---

### 3. ACSOMessage v2 (`acso/message/format.py`)

**What it does:** Wire format for all inter-agent messages. Frozen dataclasses prevent mutation.
Removes `sensitivity_hint` and `zkp_statements` from v1 (both were BLOCKER 07 — agent control of
security). `SecurityMode(str, Enum)` allows both enum semantics and string comparison.

**Files:** `acso/message/format.py`

**Key types:**
- `ACSOMessage` (13 fields, frozen) — wire message with `hmac_tag` field (empty until sealed)
- `AgentRequest` (frozen) — input to the orchestrator
- `SecurityMode` — ZKP, SD, DP, PLAIN, BLOCKED
- `ProtocolVersion` — V2="acso-v2"

**Status:** ✅ Complete. `canonical_payload_bytes()` exists but `MessageIntegrityLayer` that calls
it is not yet written.

---

### 4. Randomness Abstraction (`acso/privacy/randomness.py`)

**What it does:** Prevents `random.random()` or `random.uniform()` anywhere in `acso/` except
inside this file. Production code uses `CryptographicRandomnessSource` (wraps `os.urandom()`).
Research/benchmark code uses `SeededRandomnessSource` which requires explicit opt-in flag.

**Files:** `acso/privacy/randomness.py`

**Status:** ✅ Complete. One future task: replace constructor flag with YAML-config check (Phase 5).

---

### 5. ZKP Subsystem (BLOCKER 01 — Resolved)

**What it does:** Full Fiat-Shamir sigma-protocol replacing v1's string-length check. Prover
generates cryptographically bound proofs; verifier performs 9-step algorithm including constant-time
HMAC comparison and nonce replay prevention.

**Files:**
- `acso/crypto/zkp/types.py` — `ZKPProof`, `ZKPVerificationResult` (frozen dataclasses)
- `acso/crypto/zkp/predicates.py` — 5 predicate classes + `get_predicate()` factory
- `acso/crypto/zkp/statement_map.py` — `ZKPTaskStatementMapper` (internal task→statement mapping)
- `acso/crypto/zkp/protocol.py` — `ZKPProtocol` (prover + HKDF key derivation)
- `acso/crypto/zkp/verifier.py` — `ZKPVerifier` (9-step cryptographic verifier)

**Protocol formulas:**
```
signing_key = HKDF-SHA-256(prover_key, salt=b"acso-zkp-salt-v2", info=session_id)
commitment  = SHA-256(nonce | prover_key.hex() | statement | json(result))
challenge   = SHA-256(commitment | statement | nonce)
response    = HMAC-SHA-256(signing_key, challenge | statement | json(result))
```

**Security properties:** Completeness ✅, Soundness ✅, Result-binding ✅, Replay prevention ✅

**Tests:** 55 unit + 6 adversarial tests. All pass.

**Status:** ✅ Complete. One limitation: in-memory nonce store (no cross-session persistence).

---

## Remaining Work

### Critical (blocks all end-to-end functionality)

1. ~~**Selective Disclosure engine** (`acso/crypto/selective_disclosure/`) — BLOCKER 02~~  
   ✅ **RESOLVED.** Engine + verifier + commitment primitives + 80 new tests. 141/141 passing.

2. **HMAC transport integrity** (`acso/transport/integrity.py`) — BLOCKER 09  
   Without this, `security_mode` is unauthenticated — adversary can flip ZKP→PLAIN on the wire.

3. **Nonce manager** (`acso/transport/nonce.py`)  
   Message-level replay prevention with clock-skew window enforcement.

4. **DP mechanisms** (`acso/privacy/mechanisms.py`) — BLOCKER 03  
   v1 DP uses non-CSPRNG, wrong composition formula, no budget ledger.

5. **DP budget ledger** (`acso/privacy/ledger.py`) — BLOCKER 03  
   Sequential composition (Dwork 2006): total = Σεᵢ, not product.

### High (blocks orchestration)

6. **All YAML config files** (13 files in `configs/`) — required by Phase 3 loaders
7. **Policy loader** (`acso/orchestration/policy_loader.py`)
8. **Risk analyzer v2** (`acso/orchestration/risk_analyzer.py`) — BLOCKER 07/08
9. **Trust engine** (`acso/orchestration/trust_engine.py`) — BLOCKER 06
10. **Strategy selector v2** (`acso/orchestration/strategy_selector.py`)
11. **Pipeline / SecurityOrchestrator** (`acso/orchestration/pipeline.py`)

### Medium (blocks demo and publication)

12. **Unified audit system** (`acso/audit/`) — BLOCKER (three separate v1 systems, no chain)
13. **Demo replacement** (`acso/demo/`) — BLOCKER 04/05
14. **DP field policy registry** (`acso/privacy/field_policies.py`)

### Low (publication, not core functionality)

15. **Experimental framework** (`experiments/run_experiments.py`)
16. **Benchmark suite** (`tests/benchmarks/`)
17. **Seeded randomness YAML integration** (Phase 5)
18. **Missing adversarial tests**: `test_downgrade_attacks.py`, `test_replay_attacks.py`, `test_malformed_messages.py`

---

## Known Bugs

### v2 (current codebase)

1. **`verifier.py` docstring is stale** (line 19): says `response = HMAC(key, challenge|statement)` — 
   the actual implementation covers `challenge|statement|json(result)`. Docstring was not updated 
   after the result-binding bugfix. The code is correct; only the docstring is wrong.

2. **`test_forged_proofs.py::test_a_for_05`** (line 210): The forged response uses  
   `_hmac_sha256_hex(fake_signing_key, forged_challenge, "insurance_active")` — only 2 parts, 
   missing `json.dumps(result)` third argument (mirrors the pre-fix protocol). The test still passes  
   because the response is computed with the wrong signing key anyway, causing `response_mismatch`.  
   However, the forged proof is not internally consistent with the fixed protocol.

3. **In-memory nonce storage**: `ZKPVerifier._used_proof_nonces` does not survive restart.
   Replay protection is session-scoped only.

### v1 (not to be fixed in v1; will be replaced)

4. `crypto/zkp.py:157-161` — ZKP verifier is a string-length check only.
5. `crypto/selective_disclosure.py:101` — `"verifiable": True` hardcoded.
6. `crypto/selective_disclosure.py` — salt computed but never transmitted.
7. `crypto/dp.py:35` — `random.uniform()` (not CSPRNG).
8. `crypto/dp.py:113` — `global_epsilon × fields_touched` (wrong composition).
9. `orchestration/acso_engine.py:184` — hardcoded fallback ZKP statements.
10. `orchestration/acso_engine.py:233` — fresh `DifferentialPrivacySanitizer` per call.
11. `orchestration/policy_engine.py:36` — `max_risk_allowed=100` is dead code.
12. `orchestration/risk_analyzer.py:84` — `requester_trusted` defaults to `True`.
13. `demo/run_demo.py:178-185` — unconditional `print("[OK]...")` assertions.

---

## Technical Debt

1. **No git repository** — all work is untracked. Priority: initialise immediately.
2. **No CI pipeline** — no automated test runs on change.
3. **No `mypy` / type checking** — annotations exist but are not enforced.
4. **`SeededRandomnessSource` guard is a constructor flag**, not YAML-driven. Deferred to Phase 5.
5. **`HKDF` is single-block only** (length ≤ 32). Will error if longer keys are needed in future.
6. **`ZKPVerifier` does not check `proof.proof_version`** — no protocol version negotiation.
7. **v1 and v2 coexist on disk** — confusing for new contributors. v1 files should be deleted in 
   Phase 3 after integration test coverage is established.
8. **No `PyYAML` installed** — will fail at first YAML load in Phase 3.
9. **`ACSOMessage.canonical_payload_bytes()` is unused** — exists for `MessageIntegrityLayer` 
   which is not yet written.
10. **`EligibilityCheck.evaluate()` uses `.get()` silently** — if required keys are absent, 
    returns False instead of raising. Low risk but inconsistent.

---

## Immediate Next Task

**Implement Selective Disclosure (BLOCKER 02)**

Create the following files:

```
acso/crypto/selective_disclosure/__init__.py
acso/crypto/selective_disclosure/types.py       # OpeningProof, SDPresentation
acso/crypto/selective_disclosure/engine.py      # SelectiveDisclosureEngine
acso/crypto/selective_disclosure/verifier.py    # SDVerifier
tests/unit/crypto/test_sd_engine.py             # U-SD-01 through U-SD-07
tests/unit/crypto/test_sd_verifier.py           # U-SDV-01 through U-SDV-05
```

**Definition of done:**
- `disease` is never in `disclosed_attributes` even when present in input
- `OpeningProof.salt` is a 32-hex CSPRNG value (not hardcoded, not empty)
- `SDVerifier.verify()` reconstructs hash from salt and compares — no hardcoded booleans
- `SDVerifier` returns `SDVerificationResult` with tampered-value detection
- All new tests pass; all 61 existing tests still pass

See `docs/NEXT_STEPS.md` for full implementation specification.
