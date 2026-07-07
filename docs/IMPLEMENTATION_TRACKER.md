# ACSO-A2A — Implementation Tracker

**Last updated:** 2026-07-01 (SD subsystem complete — 141/141 tests passing)  
**Overall completion:** ~25% of total roadmap

Legend:  
✅ Complete — implemented, tested, all tests pass  
⚠️ Partial — some implementation exists but missing tests, features, or bugfixes  
❌ Missing — not yet created  
🚫 Blocked — depends on missing prerequisite  
📝 Planned — specified but not yet written to disk

---

## Phase 0 — v1 Baseline Prototype

**Status:** ✅ Complete (100%)  
**Purpose:** Runnable end-to-end demo. Source material being replaced by v2.

| File | Status | Notes |
|------|--------|-------|
| `agent/base_agent.py` | ✅ Complete | v1; has `print()` violations; not modified |
| `agent/hospital_agent.py` | ✅ Complete | v1; not modified |
| `agent/insurance_agent.py` | ✅ Complete | v1; not modified |
| `crypto/zkp.py` | ✅ Complete | v1; string-length verifier (BLOCKER 01) — replaced by v2 |
| `crypto/selective_disclosure.py` | ✅ Complete | v1; salt not transmitted (BLOCKER 02) — being replaced |
| `crypto/dp.py` | ✅ Complete | v1; non-CSPRNG (BLOCKER 03, 10) — being replaced |
| `orchestration/acso_engine.py` | ✅ Complete | v1; multiple blockers — being replaced |
| `orchestration/policy_engine.py` | ✅ Complete | v1; dead policy ceiling (BLOCKER 08) — being replaced |
| `orchestration/risk_analyzer.py` | ✅ Complete | v1; sensitivity_hint (BLOCKER 07) — being replaced |
| `orchestration/strategy_selector.py` | ✅ Complete | v1; not modified |
| `protocol/message_format.py` | ✅ Complete | v1 AgentRequest with sensitivity_hint — replaced by v2 |
| `protocol/mcp_a2a_layer.py` | ✅ Complete | v1; not modified |
| `demo/run_demo.py` | ✅ Complete | v1; unconditional assertions (BLOCKER 04, 05) — being replaced |

**Phase 0 assessment:** The prototype is functional and demonstrates the architecture. All 13
critical defects documented in the security audit are known and tracked as blockers.

---

## Phase 1 — Critical Cryptographic Fixes

**Status:** ⚠️ In Progress (65%)  
**Purpose:** Fix the ZKP, SD, and transport integrity failures that make v1 cryptographically
unsound.

### Foundations (required by Phase 1 crypto)

| File | Status | Notes |
|------|--------|-------|
| `acso/__init__.py` | ✅ Complete | Package marker |
| `acso/core/__init__.py` | ✅ Complete | Package marker |
| `acso/core/exceptions.py` | ✅ Complete | All 15 exception classes |
| `acso/core/registry.py` | ✅ Complete | `SensitiveAttributeRegistry` with `disease` |
| `acso/message/__init__.py` | ✅ Complete | Package marker |
| `acso/message/format.py` | ✅ Complete | `ACSOMessage` v2, `AgentRequest` v2 (no sensitivity_hint) |
| `acso/privacy/__init__.py` | ✅ Complete | Package marker |
| `acso/privacy/randomness.py` | ✅ Complete | `RandomnessSource` ABC + 2 implementations |

### ZKP subsystem (BLOCKER 01)

| File | Status | Notes |
|------|--------|-------|
| `acso/crypto/__init__.py` | ✅ Complete | Package marker |
| `acso/crypto/zkp/__init__.py` | ✅ Complete | Package marker |
| `acso/crypto/zkp/types.py` | ✅ Complete | `ZKPProof`, `ZKPVerificationResult` |
| `acso/crypto/zkp/predicates.py` | ✅ Complete | 5 predicates + `get_predicate()` factory |
| `acso/crypto/zkp/statement_map.py` | ✅ Complete | `ZKPTaskStatementMapper` |
| `acso/crypto/zkp/protocol.py` | ✅ Complete | Fiat-Shamir prover + HKDF |
| `acso/crypto/zkp/verifier.py` | ✅ Complete | 9-step cryptographic verifier |

**BLOCKER 01 resolution:** ✅ Resolved  
The v1 ZKP verifier checked only `len(commitment) > 10 and len(challenge) > 10 and len(response) > 10`.
The v2 verifier performs a 9-step Fiat-Shamir verification with HKDF-derived signing key,
SHA-256 challenge reconstruction, and constant-time HMAC comparison.

**Post-implementation bugfix:** `result` must be included in the HMAC response input
(`challenge | statement | json(result)`). Discovered when `test_tampered_result_fails` failed with
`valid=True`. Fixed in both `protocol.py` and `verifier.py`. 61/61 tests pass.

### Selective Disclosure (BLOCKER 02)

| File | Status | Notes |
|------|--------|-------|
| `acso/crypto/selective_disclosure/__init__.py` | ✅ Complete | Public API exports |
| `acso/crypto/selective_disclosure/types.py` | ✅ Complete | `OpeningProof`, `SDPresentation` (frozen dataclasses) |
| `acso/crypto/selective_disclosure/commitment.py` | ✅ Complete | `generate_salt`, `compute_commitment`, `verify_commitment` |
| `acso/crypto/selective_disclosure/engine.py` | ✅ Complete | `SelectiveDisclosureEngine`, `SimpleDomainPolicy` |
| `acso/crypto/selective_disclosure/verifier.py` | ✅ Complete | `SDVerifier`, `SDVerificationResult` |

**BLOCKER 02 status:** ✅ Resolved  
v1 `crypto/selective_disclosure.py` had two independent defects:
1. `"verifiable": True` hardcoded (line 101) — now performs real SHA-256 commitment recomputation
2. Salt never transmitted — `OpeningProof.salt` now transmits the 32-hex-char salt to verifier  
`attribute_key` bound in pre-image prevents attribute-swapping attacks (test U-SDV-15).  
141/141 tests passing (80 new SD tests + 61 pre-existing ZKP tests).

### Transport integrity (BLOCKER 09)

| File | Status | Notes |
|------|--------|-------|
| `acso/transport/__init__.py` | ❌ Missing | |
| `acso/transport/integrity.py` | ❌ Missing | `MessageIntegrityLayer` |
| `acso/transport/nonce.py` | ❌ Missing | `NonceManager` with clock-skew |

**BLOCKER 09 status:** ❌ Not resolved  
v1 has no HMAC on messages. `security_mode` is unauthenticated — adversary can flip ZKP→PLAIN.
`ACSOMessage` v2 has `hmac_tag` field but `MessageIntegrityLayer` not yet written.

### Phase 1 test coverage

| File | Status | Notes |
|------|--------|-------|
| `tests/conftest.py` | ✅ Complete | Shared fixtures, function-scoped |
| `tests/unit/__init__.py` | ✅ Complete | |
| `tests/unit/crypto/__init__.py` | ✅ Complete | |
| `tests/unit/crypto/test_zkp_protocol.py` | ✅ Complete | 19 tests |
| `tests/unit/crypto/test_zkp_verifier.py` | ✅ Complete | 12 tests |
| `tests/unit/crypto/test_zkp_predicates.py` | ✅ Complete | 17 tests (+ 4 structural) |
| `tests/adversarial/__init__.py` | ✅ Complete | |
| `tests/adversarial/test_forged_proofs.py` | ✅ Complete | 7 adversarial tests |
| `tests/unit/crypto/test_sd_types.py` | ✅ Complete | 15 tests (T-SD-TYPE-01 through 15) |
| `tests/unit/crypto/test_sd_commitment.py` | ✅ Complete | 21 tests (T-SD-COM-01 through 17 + cross-type) |
| `tests/unit/crypto/test_sd_engine.py` | ✅ Complete | 21 tests (U-SD-01 through 21) |
| `tests/unit/crypto/test_sd_verifier.py` | ✅ Complete | 23 tests (U-SDV-01 through 20 + 3 integration) |
| `tests/unit/transport/test_integrity.py` | ❌ Missing | U-INT-01 through U-INT-07 |
| `tests/unit/transport/test_nonce_manager.py` | ❌ Missing | U-NON-01 through U-NON-06 |
| `tests/adversarial/test_downgrade_attacks.py` | ❌ Missing | A-DWN-01 through A-DWN-05 |
| `tests/adversarial/test_replay_attacks.py` | ❌ Missing | A-REP-01 through A-REP-04 |
| `tests/adversarial/test_malformed_messages.py` | ❌ Missing | A-MAL-01 through A-MAL-06 |

**Phase 1 completion:** ~65% (ZKP done, SD done; transport missing)

---

## Phase 2 — Differential Privacy Correctness

**Status:** ❌ Not Started (0%)  
**Purpose:** Fix v1 DP's non-CSPRNG randomness, wrong composition formula, and missing budget accumulation.

| File | Status | Notes |
|------|--------|-------|
| `acso/privacy/mechanisms.py` | ❌ Missing | Laplace, RandomizedResponse, Exponential, Geometric |
| `acso/privacy/ledger.py` | ❌ Missing | `PrivacyBudgetLedger` with Σεᵢ composition |
| `acso/privacy/field_policies.py` | ❌ Missing | `FieldPolicyRegistry` loading `epsilon_config.yaml` |
| `configs/epsilon_config.yaml` | ❌ Missing | Per-field DP mechanism, epsilon, sensitivity, clip |
| `tests/unit/privacy/test_mechanisms.py` | ❌ Missing | U-DP-01 through U-DP-09 |
| `tests/unit/privacy/test_ledger.py` | ❌ Missing | U-LED-01 through U-LED-06 |
| `tests/unit/privacy/test_field_policies.py` | ❌ Missing | |
| `tests/unit/privacy/test_randomness.py` | ❌ Missing | |

**BLOCKER 03 status:** ❌ Not resolved  
v1 defects: `random.uniform()` (not CSPRNG), `global_epsilon × fields_touched` (wrong formula),
fresh `DifferentialPrivacySanitizer` per call (no budget state), no `disease` suppression.

**BLOCKER 10 status:** ⚠️ Partially resolved  
`acso/privacy/randomness.py` is written (CSPRNG interface defined). v1 `crypto/dp.py` still
uses `random.uniform()` directly and will continue to do so until Phase 2.

---

## Phase 3 — Orchestration and Control Flow

**Status:** ❌ Not Started (0%)  
**Purpose:** Replace v1 orchestration engine with layered v2 orchestrator using policy loader,
trust engine, and 12-stage pipeline.

### Config files

| File | Status | Notes |
|------|--------|-------|
| `configs/policies/regulations/hipaa.yaml` | ❌ Missing | `max_risk_allowed: 85` |
| `configs/policies/domains/medical.yaml` | ❌ Missing | `max_risk_allowed: 75, min_strategy: SD` |
| `configs/policies/domains/financial.yaml` | ❌ Missing | |
| `configs/policies/domains/legal.yaml` | ❌ Missing | `max_risk_allowed: 70` |
| `configs/policies/domains/generic.yaml` | ❌ Missing | |
| `configs/policies/domains/generic_insurance.yaml` | ❌ Missing | |
| `configs/risk_config.yaml` | ❌ Missing | task_base_scores, attribute_modifiers, thresholds |
| `configs/strategy_config.yaml` | ❌ Missing | 5×5 risk×trust table |
| `configs/trust_config.yaml` | ❌ Missing | tier thresholds, score mutations |
| `configs/audit_config.yaml` | ❌ Missing | genesis_hash, output_path |
| `configs/replay_config.yaml` | ❌ Missing | skew_window_seconds |

### Orchestration modules

| File | Status | Notes |
|------|--------|-------|
| `acso/orchestration/__init__.py` | ❌ Missing | |
| `acso/orchestration/context.py` | ❌ Missing | `OrchestratorContext` (mutable accumulator) |
| `acso/orchestration/risk_analyzer.py` | ❌ Missing | Replaces v1; no sensitivity_hint; CRITICAL level |
| `acso/orchestration/trust_engine.py` | ❌ Missing | Default PROVISIONAL; no agent self-certification |
| `acso/orchestration/strategy_selector.py` | ❌ Missing | 5×5 table; domain floor |
| `acso/orchestration/policy_engine.py` | ❌ Missing | Hierarchy validation; disease in forbidden_attrs |
| `acso/orchestration/policy_loader.py` | ❌ Missing | YAML parsing; inheritance; hierarchy check |
| `acso/orchestration/pipeline.py` | ❌ Missing | `SecurityOrchestrator` 12-stage pipeline |

### Demo replacement

| File | Status | Notes |
|------|--------|-------|
| `acso/demo/__init__.py` | ❌ Missing | |
| `acso/demo/scenarios.py` | ❌ Missing | `DemoVerifier`, `ScenarioSpec` |
| `acso/demo/run_demo.py` | ❌ Missing | 5 scenarios; canonical patient_record.yaml |
| `experiments/scenarios/patient_record.yaml` | ❌ Missing | Canonical patient record |

### Tests

| File | Status | Notes |
|------|--------|-------|
| `tests/integration/test_zkp_pipeline.py` | ❌ Missing | I-01 through I-10 |
| `tests/integration/test_sd_pipeline.py` | ❌ Missing | I-SD-01 through I-SD-05 |
| `tests/integration/test_dp_pipeline.py` | ❌ Missing | I-DP-01 through I-DP-05 |
| `tests/integration/test_policy_enforcement.py` | ❌ Missing | P-01 through P-08 |

**BLOCKER 04 status:** ❌ Not resolved — demo still pre-engineers data  
**BLOCKER 05 status:** ❌ Not resolved — assertions still unconditional  
**BLOCKER 06 status:** ❌ Not resolved — default trust still True  
**BLOCKER 07 status:** ⚠️ Partially resolved — zkp_statements/sensitivity_hint removed from format; orchestrator not yet written to enforce this  
**BLOCKER 08 status:** ❌ Not resolved — policy ceiling dead code not fixed  

---

## Phase 4 — Unified Audit System

**Status:** ❌ Not Started (0%)  
**Purpose:** Replace three separate v1 audit systems with a single hash-chained audit engine.

| File | Status | Notes |
|------|--------|-------|
| `acso/audit/__init__.py` | ❌ Missing | |
| `acso/audit/types.py` | ❌ Missing | `AuditEvent`, `AuditEventType` |
| `acso/audit/engine.py` | ❌ Missing | Hash-chained audit; single `transaction_id` |
| `tests/unit/audit/test_audit_engine.py` | ❌ Missing | U-AUD-01 through U-AUD-07 |

**v1 audit fragmentation:**
- `orchestration/acso_engine.py` → `_decision_log` (list)
- `orchestration/policy_engine.py` → `_audit_trail` (list)
- `protocol/mcp_a2a_layer.py` → `_message_log` (list)

All three systems have no shared `transaction_id`. It is impossible to correlate a policy decision
with its corresponding message transmission. The v2 audit engine uses a single transaction ID
threading through the 12-stage pipeline.

**Audit hash chain formula:**
```
chain_hash[n] = SHA-256(chain_hash[n-1] + b"|" + canonical_bytes(event[n]))
```
First event uses `genesis_hash` from `audit_config.yaml` as `chain_hash[-1]`.

---

## Phase 5 — Experimental Framework

**Status:** ❌ Not Started (0%)  
**Purpose:** Reproducible benchmarking for paper results (Table III latency, noise distributions).

| File | Status | Notes |
|------|--------|-------|
| `configs/experiments/seed.yaml` | ❌ Missing | master_seed, research_mode flag |
| `experiments/run_experiments.py` | ❌ Missing | |
| `experiments/analysis/plot_latency.py` | ❌ Missing | |
| `experiments/analysis/plot_noise_dist.py` | ❌ Missing | |
| `tests/benchmarks/test_latency_per_mode.py` | ❌ Missing | 1,000 iterations/mode |
| `tests/benchmarks/test_dp_noise_distribution.py` | ❌ Missing | 10,000 samples |
| `tests/benchmarks/test_composition_accuracy.py` | ❌ Missing | Sequential Σεᵢ assertion |

**Note:** `SeededRandomnessSource` currently uses `_research_mode_override=True` flag. When Phase 5
is reached, replace this with a check of `configs/experiments/seed.yaml` for `research_mode: true`.

---

## Phase 6 — Integration and End-to-End Validation

**Status:** ❌ Not Started (0%)  
**Purpose:** Full 5-scenario demo run without assertion failure; all subsystems integrated.

| File | Status | Notes |
|------|--------|-------|
| (All Phase 1–5 modules) | Required | Phase 6 is integration only |
| `tests/integration/test_e2e_demo.py` | ❌ Missing | Full demo scenarios as tests |

**Demo scenarios:**
- S1: ZKP, `eligibility_check`, InsuranceAgent as PROVISIONAL requester
- S2: SD, `claim_verification`, InsuranceAgent as ESTABLISHED requester
- S3: DP, `risk_assessment`, population-level query
- S4: SD escalated to ZKP (high-sensitivity field detected)
- S5: ZKP after trust demotion (previously ESTABLISHED → PROVISIONAL)

All 5 scenarios must use identical `full_patient_record` from YAML. `disease` must never appear
in any `ACSOMessage.secured_payload`.

---

## Phase 7 — Publication Preparation

**Status:** ❌ Not Started (0%)

| Item | Status | Notes |
|------|--------|-------|
| Performance benchmarks complete | ❌ Missing | Paper Table III |
| Noise distribution validation | ❌ Missing | Paper Figure 4 |
| Security proof writeup | ❌ Missing | USENIX Security Section 5 |
| Threat model formalisation | ❌ Missing | |
| Comparison with related work | ❌ Missing | |

---

## Blocker Resolution Summary

| Blocker | Description | Status |
|---------|-------------|--------|
| BLOCKER 01 | ZKP soundness (string-length check) | ✅ Resolved |
| BLOCKER 02 | SD verification (hardcoded True, no salt) | ✅ Resolved |
| BLOCKER 03 | DP composition (wrong formula, non-CSPRNG) | ❌ Not resolved |
| BLOCKER 04 | Demo autonomy (pre-engineered data) | ❌ Not resolved |
| BLOCKER 05 | Demo assertions (unconditional print) | ❌ Not resolved |
| BLOCKER 06 | Trust default (True instead of PROVISIONAL) | ❌ Not resolved |
| BLOCKER 07 | Agent control of security (sensitivity_hint, zkp_statements) | ⚠️ Partial (format done; orchestrator missing) |
| BLOCKER 08 | Policy ceiling dead code (max_risk=100) | ❌ Not resolved |
| BLOCKER 09 | HMAC transport integrity (mode-downgrade attack) | ❌ Not resolved |
| BLOCKER 10 | CSPRNG (random.uniform in DP) | ⚠️ Partial (interface written; DP not yet uses it) |

---

## Implemented vs Missing Summary

### ✅ Implemented (complete)

- `acso/core/exceptions.py` — 15 exception classes
- `acso/core/registry.py` — `SensitiveAttributeRegistry`
- `acso/message/format.py` — `ACSOMessage` v2, `AgentRequest` v2
- `acso/privacy/randomness.py` — `RandomnessSource` + 2 implementations
- `acso/crypto/zkp/types.py` — `ZKPProof`, `ZKPVerificationResult`
- `acso/crypto/zkp/predicates.py` — 5 predicates + factory
- `acso/crypto/zkp/statement_map.py` — `ZKPTaskStatementMapper`
- `acso/crypto/zkp/protocol.py` — ZKP prover (HKDF + Fiat-Shamir)
- `acso/crypto/zkp/verifier.py` — ZKP verifier (9-step)
- `acso/crypto/selective_disclosure/__init__.py` — public SD API
- `acso/crypto/selective_disclosure/types.py` — `OpeningProof`, `SDPresentation`
- `acso/crypto/selective_disclosure/commitment.py` — `generate_salt`, `compute_commitment`, `verify_commitment`
- `acso/crypto/selective_disclosure/engine.py` — `SelectiveDisclosureEngine`, `SimpleDomainPolicy`
- `acso/crypto/selective_disclosure/verifier.py` — `SDVerifier`, `SDVerificationResult`
- `tests/conftest.py` — shared fixtures
- `tests/unit/crypto/test_zkp_protocol.py` — 19 tests
- `tests/unit/crypto/test_zkp_verifier.py` — 12 tests
- `tests/unit/crypto/test_zkp_predicates.py` — 17 tests
- `tests/unit/crypto/test_sd_types.py` — 15 tests
- `tests/unit/crypto/test_sd_commitment.py` — 21 tests
- `tests/unit/crypto/test_sd_engine.py` — 21 tests
- `tests/unit/crypto/test_sd_verifier.py` — 23 tests
- `tests/adversarial/test_forged_proofs.py` — 7 adversarial tests
- `pytest.ini` — test configuration

### ⚠️ Partially Implemented

- BLOCKER 07 fix — format done, orchestrator missing
- BLOCKER 10 fix — interface written, DP mechanisms not yet use it

### ❌ Missing (29+ files not yet created)

Transport integrity (2 files + nonce), DP mechanisms (3 files + config), Orchestration (8 files + 11 config files), Audit system (3 files), Demo replacement (4 files + 1 YAML), Experimental framework (5 files + config), Benchmark tests (3 files), Integration tests (4 files), Additional adversarial tests (3 files)

### 🚫 Blocked

All Phase 3–7 items are blocked on Phase 1 (SD + transport) and Phase 2 (DP) completion.

---

## Webapp Implementation

**Status:** ✅ Foundation Complete

| Area | Files | Status |
|------|-------|--------|
| Backend config + exceptions + logging | 3 | ✅ |
| Backend models (8 domain models) | 8 | ✅ |
| Backend storage (InMemoryRepository) | 1 | ✅ |
| Backend services (7 services) | 7 | ✅ |
| Backend API routes (8 routers) | 8 | ✅ |
| Backend ZKP/Privacy/Trust interfaces + stubs | 3 | ✅ |
| Backend audit engine (hash-chained) | 1 | ✅ |
| Backend auth (mock, dev only) | 1 | ✅ |
| Backend main.py + router | 2 | ✅ |
| Frontend entry + App + types | 3 | ✅ |
| Frontend contexts (Theme + Auth) | 2 | ✅ |
| Frontend hooks + API client | 2 | ✅ |
| Frontend UI components (9) | 9 | ✅ |
| Frontend layout components (3) | 3 | ✅ |
| Frontend pages (18 total) | 18 | ✅ |

**Not yet wired (stubs returning HTTP 501):** ZKP proving, Selective Disclosure, DP mechanisms, Trust mutation, Policy evaluation.

---

## Overall Completion

| Phase | Required Files | Complete | % |
|-------|---------------|----------|---|
| Phase 0 (v1 baseline) | 13 | 13 | 100% |
| Phase 1 (crypto fixes) | 22 | 9 | 41% |
| Phase 2 (DP) | 8 | 0 | 0% |
| Phase 3 (orchestration) | 25 | 0 | 0% |
| Phase 4 (audit) | 4 | 0 | 0% |
| Phase 5 (experiments) | 6 | 0 | 0% |
| Phase 6 (integration) | 4 | 0 | 0% |
| Phase 7 (publication) | N/A | 0 | 0% |
| **Webapp backend** | **~30** | **~30** | **100%** |
| **Webapp frontend** | **38** | **38** | **100%** |
| **Total** | **~150** | **~90** | **~60%** |
