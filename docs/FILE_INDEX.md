# ACSO-A2A — Complete File Index

**Last updated:** 2026-07-01 (SD subsystem complete — 141/141 tests passing)  
**Total Python files:** ~85 (24 v2, 17 v1, 13 tests, ~30 webapp backend + 1 pytest.ini)  
**Total TypeScript/TSX files:** 38 (webapp frontend)

---

## v2 Package — `acso/`

### `acso/__init__.py`
| Property | Value |
|----------|-------|
| **Purpose** | Package marker for v2 root |
| **LOC** | 1 |
| **Classes** | None |
| **Functions** | None |
| **Imports** | None |
| **Who uses it** | Python import system |
| **Status** | ✅ Complete |

---

### `acso/core/__init__.py`
| Property | Value |
|----------|-------|
| **Purpose** | Package marker for `acso.core` sub-package |
| **LOC** | 1 |
| **Status** | ✅ Complete |

---

### `acso/core/exceptions.py`
| Property | Value |
|----------|-------|
| **Purpose** | Central definition of all 15 ACSO custom exception classes. Prevents circular imports that arise when exceptions are defined in their raising modules. |
| **Approx LOC** | 187 |
| **Classes** | `ACSORootError`, `ConfigurationError`, `PolicyNotFound`, `PolicyParseError`, `PolicyHierarchyViolation`, `UnknownStatementError`, `UnknownTaskError`, `InsufficientDataError`, `ReplayDetected`, `MessageExpired`, `IntegrityCheckFailed`, `BudgetExhausted`, `ChainIntegrityError`, `PipelineAborted`, `AgentNotRegistered` |
| **Functions** | None |
| **Imports** | `typing` |
| **Who uses it** | Every `acso/` module |
| **Status** | ✅ Complete |
| **Notes** | `ReplayDetected.__init__(nonce: str)` stores nonce. `BudgetExhausted.__init__(subject_id, consumed, ceiling)`. `InsufficientDataError.__init__(required_keys: frozenset[str])`. `PolicyHierarchyViolation.__init__(child_name, parent_name, field, child_value, parent_value)`. |

---

### `acso/core/registry.py`
| Property | Value |
|----------|-------|
| **Purpose** | `SensitiveAttributeRegistry`: single canonical frozenset source for all sensitive attribute definitions. Replaces 4 inconsistent v1 inline dicts. |
| **Approx LOC** | 60 |
| **Classes** | `SensitiveAttributeRegistry` (not instantiated; class attributes only) |
| **Functions** | None |
| **Imports** | None |
| **Who uses it** | `acso/crypto/zkp/predicates.py`, selective_disclosure engine (not yet written), DP field policies (not yet written), orchestration risk analyzer (not yet written), tests |
| **Status** | ✅ Complete |
| **Notes** | Has `__init_subclass__` guard — cannot be subclassed. `ALWAYS_PROTECT` = 8 attributes including `disease`. `SENSITIVE_FOR_RISK` is a superset used for risk scoring only. |

**Class attributes:**
```python
ALWAYS_PROTECT: frozenset[str] = frozenset({
    "disease", "diagnosis", "raw_diagnosis", "ssn",
    "name", "identity", "address", "dob"
})
SENSITIVE_FOR_RISK: frozenset[str] = ALWAYS_PROTECT | frozenset({
    "insurance_active", "policy_number", "treatment_active", "disease_category"
})
FINANCIAL_IDENTIFIERS: frozenset[str] = frozenset({
    "policy_number", "account_number", "credit_score", "transaction_history"
})
```

---

### `acso/message/__init__.py`
| Property | Value |
|----------|-------|
| **Purpose** | Package marker for `acso.message` |
| **LOC** | 1 |
| **Status** | ✅ Complete |

---

### `acso/message/format.py`
| Property | Value |
|----------|-------|
| **Purpose** | Wire format for all v2 inter-agent communication. `ACSOMessage` is the message type; `AgentRequest` is the orchestrator input. |
| **Approx LOC** | 150 |
| **Classes** | `ACSOMessage` (frozen dataclass), `AgentRequest` (frozen dataclass) |
| **Enums** | `SecurityMode(str, Enum)`: ZKP, SD, DP, PLAIN, BLOCKED; `ProtocolVersion(str, Enum)`: V2="acso-v2" |
| **Functions** | None (property methods on dataclasses) |
| **Imports** | `hashlib`, `json`, `dataclasses`, `enum`, `typing` |
| **Who uses it** | `acso/crypto/zkp/verifier.py`, `acso/transport/integrity.py` (not yet written), `acso/orchestration/pipeline.py` (not yet written), tests |
| **Status** | ✅ Complete |
| **Notes** | `sensitivity_hint` and `zkp_statements` removed vs v1. `hmac_tag` field present but empty until `MessageIntegrityLayer.seal()` populates it. Fields 1–11 are HMAC-covered; 12–13 are not. `message_id = SHA-256(tx_id + ":" + nonce + ":" + timestamp)[:32]`. Dict fields use `field(hash=False)` to allow frozen dataclass hashing. |

**`ACSOMessage` fields:** `transaction_id`, `nonce`, `timestamp_iso`, `protocol_version`, `requester_id`, `target_id`, `task`, `domain`, `security_mode`, `secured_payload: dict`, `proof: dict`, `audit_metadata: dict`, `hmac_tag: str`  
**`AgentRequest` fields:** `requester_id`, `target_id`, `task`, `domain`, `context: dict`

---

### `acso/privacy/__init__.py`
| Property | Value |
|----------|-------|
| **Purpose** | Package marker for `acso.privacy` |
| **LOC** | 1 |
| **Status** | ✅ Complete |

---

### `acso/privacy/randomness.py`
| Property | Value |
|----------|-------|
| **Purpose** | Controlled randomness interface. Prevents direct `random.random()` calls anywhere in `acso/` except here. |
| **Approx LOC** | 145 |
| **Classes** | `RandomnessSource` (ABC), `CryptographicRandomnessSource`, `SeededRandomnessSource` |
| **Functions** | None |
| **Imports** | `random`, `abc`, `typing` |
| **Who uses it** | `acso/crypto/zkp/protocol.py`, `acso/privacy/mechanisms.py` (not yet written), tests |
| **Status** | ✅ Complete |
| **Notes** | `CryptographicRandomnessSource` wraps `random.SystemRandom()` (→ `os.urandom()`). `SeededRandomnessSource` raises `RuntimeError` unless `_research_mode_override=True`. `prover_key` in `ZKPProtocol` uses `secrets.token_bytes()` directly, bypassing `RandomnessSource` — intentional (key generation always CSPRNG). |

**ABC methods:** `uniform(low: float, high: float) → float`, `float01() → float`, `choice(population: Sequence, weights: Sequence[float] | None) → Any`

---

### `acso/crypto/__init__.py`
| Property | Value |
|----------|-------|
| **Purpose** | Package marker for `acso.crypto` |
| **LOC** | 1 |
| **Status** | ✅ Complete |

---

### `acso/crypto/zkp/__init__.py`
| Property | Value |
|----------|-------|
| **Purpose** | Package marker for `acso.crypto.zkp` |
| **LOC** | 1 |
| **Status** | ✅ Complete |

---

### `acso/crypto/zkp/types.py`
| Property | Value |
|----------|-------|
| **Purpose** | Data types for ZKP proofs; no business logic. |
| **Approx LOC** | 94 |
| **Classes** | `ZKPProof` (frozen dataclass), `ZKPVerificationResult` (frozen dataclass) |
| **Functions** | None (methods on dataclasses) |
| **Imports** | `dataclasses`, `typing` |
| **Who uses it** | `acso/crypto/zkp/protocol.py`, `acso/crypto/zkp/verifier.py`, `acso/orchestration/pipeline.py` (not yet written), tests |
| **Status** | ✅ Complete |
| **Notes** | `ZKPProof.__post_init__` validates: commitment=64, challenge=64, response=64, nonce=32 hex chars. `to_dict()` / `from_dict()` for `ACSOMessage.proof` serialisation. Default `proof_version = "acso-zkp-v2"`. |

**`ZKPProof` fields:** `statement: str`, `result: bool`, `commitment: str`, `challenge: str`, `response: str`, `nonce: str`, `proof_version: str = "acso-zkp-v2"`  
**`ZKPVerificationResult` fields:** `valid: bool`, `statement: str`, `result: bool | None`, `reason: str | None`

---

### `acso/crypto/zkp/predicates.py`
| Property | Value |
|----------|-------|
| **Purpose** | Evaluable predicate objects for ZKP claims. Replaces v1's non-serialisable lambda dict. |
| **Approx LOC** | 188 |
| **Classes** | `PredicateBase` (ABC), `InsuranceActiveCheck`, `AgeMinimumCheck`, `EligibilityCheck`, `DiagnosisCoverageCheck`, `FraudIndicatorCheck` |
| **Functions** | `get_predicate(statement: str) → PredicateBase`, `registered_statements() → frozenset[str]` |
| **Imports** | `acso.core.exceptions`, `acso.core.registry` |
| **Who uses it** | `acso/crypto/zkp/protocol.py`, tests |
| **Status** | ✅ Complete |
| **Notes** | `EligibilityCheck.required_keys() ∩ ALWAYS_PROTECT = ∅` — deliberately does not require raw diagnosis. `DiagnosisCoverageCheck` reads `disease_category` (generalised), not `disease` (raw). Default coverage categories: `{"respiratory", "cardiovascular", "musculoskeletal", "neurological"}`. |

**ABC methods:** `evaluate(data: dict) → bool`, `required_keys() → frozenset[str]`

---

### `acso/crypto/zkp/statement_map.py`
| Property | Value |
|----------|-------|
| **Purpose** | Internal task→ZKP statements mapping. Agents cannot supply or override statements. Resolves BLOCKER 07 for ZKP path. |
| **Approx LOC** | 66 |
| **Classes** | `ZKPTaskStatementMapper` |
| **Functions** | None |
| **Imports** | `acso.core.exceptions` |
| **Who uses it** | `acso/orchestration/pipeline.py` (not yet written), tests |
| **Status** | ✅ Complete |
| **Notes** | `_MAP` is a compile-time constant dict. `statements_for(task)` raises `UnknownTaskError` for unknown tasks. No runtime override. |

**Mapped tasks:** `eligibility_check`, `claim_verification`, `treatment_authorisation`, `fraud_investigation`

---

### `acso/crypto/zkp/protocol.py`
| Property | Value |
|----------|-------|
| **Purpose** | ZKP prover. Implements Fiat-Shamir sigma-protocol using stdlib only. Core of BLOCKER 01 resolution. |
| **Approx LOC** | 240 |
| **Classes** | `ZKPProtocol` |
| **Functions** | `_hkdf_sha256(ikm, salt, info, length)`, `_sha256_hex(*parts)`, `_hmac_sha256_hex(key, *parts)` |
| **Imports** | `hashlib`, `hmac`, `json`, `logging`, `secrets`, `acso.core.exceptions`, `acso.crypto.zkp.predicates`, `acso.crypto.zkp.types`, `acso.privacy.randomness` |
| **Who uses it** | `acso/orchestration/pipeline.py` (not yet written), tests |
| **Status** | ✅ Complete |
| **Notes** | **STALE DOCSTRING** at line 26: says `response = HMAC(signing_key, (challenge | statement))` — actual includes `json(result)`. Code is correct; docstring needs fixing. `_prover_key` uses `secrets.token_bytes(32)` not `RandomnessSource`. HKDF salt = `b"acso-zkp-salt-v2"`, single-block only (length ≤ 32). |

**Methods:** `prove(statement, working_data, nonce) → ZKPProof`, `get_verification_key() → bytes`  
**Protocol:** `commitment = SHA-256(nonce|prover_key.hex()|statement|json(result))`, `challenge = SHA-256(commitment|statement|nonce)`, `response = HMAC-SHA-256(signing_key, challenge|statement|json(result))`

---

### `acso/crypto/zkp/verifier.py`
| Property | Value |
|----------|-------|
| **Purpose** | ZKP verifier. 9-step cryptographic verification algorithm. Core of BLOCKER 01 resolution. |
| **Approx LOC** | 214 |
| **Classes** | `ZKPVerifier` |
| **Functions** | `_sha256_hex(*parts)`, `_hmac_sha256_hex(key, *parts)` |
| **Imports** | `hashlib`, `hmac`, `json`, `logging`, `acso.core.exceptions`, `acso.crypto.zkp.types` |
| **Who uses it** | `acso/orchestration/pipeline.py` (not yet written), insurance agent (not yet in v2), tests |
| **Status** | ✅ Complete |
| **Notes** | `ReplayDetected` is raised (not returned) at step 2. Step 6 uses `hmac.compare_digest` (constant-time). Step 4 is not constant-time (acceptable: challenge is derived from public fields). Nonce is recorded only after all checks pass (step 8). In-memory nonce set — not persisted across restarts. |

**Methods:** `verify(proof: ZKPProof) → ZKPVerificationResult`, `nonces_consumed() → int`  
**Reason values:** `"invalid_field_lengths"`, `"challenge_mismatch"`, `"response_mismatch"`

---

---

### `acso/crypto/selective_disclosure/__init__.py`
| Property | Value |
|----------|-------|
| **Purpose** | Public package API for the SD subsystem |
| **Approx LOC** | 15 |
| **Exports** | `SelectiveDisclosureEngine`, `SimpleDomainPolicy`, `SDVerifier`, `SDVerificationResult`, `OpeningProof`, `SDPresentation`, `compute_commitment`, `generate_salt` |
| **Status** | ✅ Complete |

---

### `acso/crypto/selective_disclosure/types.py`
| Property | Value |
|----------|-------|
| **Purpose** | Frozen dataclasses for SD protocol — `OpeningProof` (per-attribute proof) and `SDPresentation` (full engine output) |
| **Approx LOC** | 135 |
| **Classes** | `OpeningProof` (frozen), `SDPresentation` (frozen) |
| **Status** | ✅ Complete. 15/15 tests passing. |
| **Notes** | `OpeningProof.__post_init__` validates: commitment=64 hex, salt=32 hex. `SDPresentation` has `to_dict()`/`from_dict()`, `disclosed_count`/`redacted_count` properties. `presentation_version="acso-sd-v2"`. |

**`OpeningProof` fields:** `commitment: str` (64 hex), `salt: str` (32 hex), `attribute_key: str`, `vc_id: str`, `issuer: str`, `presentation_version: str = "acso-sd-v2"`  
**`SDPresentation` fields:** `presentation_type`, `vc_id`, `issuer`, `requester`, `task`, `disclosed_attributes`, `redacted_keys`, `redaction_reasons`, `attribute_proofs`, `issued_at`, `presentation_version`

---

### `acso/crypto/selective_disclosure/commitment.py`
| Property | Value |
|----------|-------|
| **Purpose** | Low-level cryptographic primitives for per-attribute salt generation and SHA-256 commitment |
| **Approx LOC** | 85 |
| **Functions** | `generate_salt() → str`, `canonical_value_bytes(value) → bytes`, `compute_commitment(salt, key, value) → str`, `verify_commitment(commitment, salt, key, value) → bool` |
| **Imports** | `hashlib`, `hmac`, `json`, `secrets` |
| **Status** | ✅ Complete. 21/21 tests passing. |
| **Notes** | `generate_salt()` = `secrets.token_hex(16)` → 32 hex chars (128-bit CSPRNG). `compute_commitment` raises `ValueError` for salt≠32 chars or empty key. `verify_commitment` uses `hmac.compare_digest` (constant-time). Canonical JSON = `json.dumps(value, sort_keys=True, separators=(',', ':'))`. |

**Commitment formula:** `SHA-256(salt.encode() + b"|" + key.encode() + b"|" + canonical_json(value).encode())`

---

### `acso/crypto/selective_disclosure/engine.py`
| Property | Value |
|----------|-------|
| **Purpose** | `SelectiveDisclosureEngine` — stateless engine applying three-layer attribute filtering and generating per-attribute commitments |
| **Approx LOC** | 165 |
| **Classes** | `SimpleDomainPolicy` (frozen dataclass, temporary shim), `SelectiveDisclosureEngine` |
| **Imports** | `hashlib`, `json`, `logging`, `secrets`, `uuid`, `acso.core.registry`, `acso.crypto.selective_disclosure.commitment`, `acso.crypto.selective_disclosure.types` |
| **Who uses it** | `acso/orchestration/pipeline.py` (not yet written), `webapp/backend/app/privacy/interfaces.py` (stub), tests |
| **Status** | ✅ Complete. 21/21 tests passing. |
| **Notes** | `SimpleDomainPolicy` is a temporary shim; `policy_loader.py` (Phase 3) will replace it. Raises `ValueError` for empty `task` or `requester`. New UUID `vc_id` per `disclose()` call. No `print()` — uses `logging.getLogger(__name__)`. |

**Three-layer filtering (priority order):**
1. `SensitiveAttributeRegistry.ALWAYS_PROTECT` → reason `"ALWAYS_PROTECTED"`
2. `SimpleDomainPolicy.forbidden_attributes` → reason `"POLICY_FORBIDDEN"`
3. Key not in `disclosure_schema.get(task, all_keys)` → reason `"NOT_IN_SCHEMA"`

---

### `acso/crypto/selective_disclosure/verifier.py`
| Property | Value |
|----------|-------|
| **Purpose** | `SDVerifier` — stateless verifier that reconstructs commitments from transmitted salts and compares with constant-time HMAC |
| **Approx LOC** | 220 |
| **Classes** | `SDVerificationResult` (frozen dataclass), `SDVerifier` |
| **Imports** | `logging`, `dataclasses`, `acso.crypto.selective_disclosure.commitment`, `acso.crypto.selective_disclosure.types` |
| **Who uses it** | `acso/orchestration/pipeline.py` (not yet written), insurance agent (not yet in v2), tests |
| **Status** | ✅ Complete. 23/23 tests passing. |
| **Notes** | `SDVerificationResult`: `verified: bool`, `valid_attrs`, `invalid_attrs`, `missing_proofs`. `verified = len(invalid)==0 and len(missing)==0`. Test U-SDV-05 asserts `'"verifiable": True' not in inspect.getsource(module)`. Salt length checked before commitment call (guards malformed proofs). `attribute_key` in commitment pre-image prevents attribute-swapping attacks. |

**Methods:** `verify(presentation: SDPresentation) → SDVerificationResult`, `verify_single(key, value, opening) → bool`

---

## v2 Package — Not Yet Written

### `acso/transport/integrity.py` ❌
**Purpose:** `MessageIntegrityLayer`. HMAC-SHA-256 over 11 canonical `ACSOMessage` fields.  
**Key:** `security_mode` (field 9) must be covered to prevent mode-downgrade attacks.

### `acso/transport/nonce.py` ❌
**Purpose:** `NonceManager`. Message-level replay prevention with ±300s clock-skew window.

### `acso/privacy/mechanisms.py` ❌
**Purpose:** Laplace, RandomizedResponse, Exponential, Geometric DP mechanisms.  
**Key:** All use injected `RandomnessSource`, NOT direct `random.uniform()`.

### `acso/privacy/ledger.py` ❌
**Purpose:** `PrivacyBudgetLedger`. Sequential composition: `total = Σεᵢ`.  
**Key:** Raise `BudgetExhausted` BEFORE deduction.

### `acso/privacy/field_policies.py` ❌
**Purpose:** `FieldPolicyRegistry`. Loads `configs/epsilon_config.yaml`.  
**Key:** ALWAYS_PROTECT fields override to REDACT regardless of YAML.

### `acso/orchestration/context.py` ❌
**Purpose:** `OrchestratorContext` — the one intentionally mutable type. Accumulates state across 12 pipeline stages.

### `acso/orchestration/risk_analyzer.py` ❌
**Purpose:** Replaces v1. No `sensitivity_hint`. Adds `RiskLevel.CRITICAL` tier (score ≥ 90 → BLOCKED).

### `acso/orchestration/trust_engine.py` ❌
**Purpose:** `TrustEngine`. Default tier = PROVISIONAL. Agents cannot self-certify.

### `acso/orchestration/strategy_selector.py` ❌
**Purpose:** 5×5 risk×trust strategy table from YAML. Domain minimum floor.

### `acso/orchestration/policy_engine.py` ❌
**Purpose:** Replaces v1. `max_risk_allowed: 85` (not 100). `disease` in `forbidden_attributes`.

### `acso/orchestration/policy_loader.py` ❌
**Purpose:** YAML parsing, inheritance resolution, `PolicyHierarchyViolation` checking.

### `acso/orchestration/pipeline.py` ❌
**Purpose:** `SecurityOrchestrator` — the 12-stage pipeline. Central class for the entire system.

### `acso/audit/types.py` ❌
**Purpose:** `AuditEvent`, `AuditEventType` enum.

### `acso/audit/engine.py` ❌
**Purpose:** Hash-chained audit. Single `transaction_id` threads through all events.

### `acso/demo/scenarios.py` ❌
**Purpose:** `DemoVerifier`, `ScenarioSpec`. Conditional (not unconditional) assertions.

### `acso/demo/run_demo.py` ❌
**Purpose:** 5 demo scenarios. All use identical canonical `patient_record.yaml`.

---

## v1 Prototype Files (DO NOT IMPORT INTO acso/)

### `agent/base_agent.py`
| Property | Value |
|----------|-------|
| **Purpose** | v1 base class for all agents |
| **Status** | Defective (unconditional print()), not modified, will be deleted in Phase 3 |

### `agent/hospital_agent.py`
| Property | Value |
|----------|-------|
| **Purpose** | v1 HospitalAgent — initiates requests with patient data |
| **Status** | Not modified, will be deleted in Phase 3 |

### `agent/insurance_agent.py`
| Property | Value |
|----------|-------|
| **Purpose** | v1 InsuranceAgent — receives SD/ZKP/DP output |
| **Status** | Not modified, will be deleted in Phase 3 |

### `crypto/zkp.py`
| Property | Value |
|----------|-------|
| **Purpose** | v1 ZKP implementation — DEFECTIVE |
| **Defects** | Verifier checks `len(commitment) > 10` only. Challenge = `SHA-256(statement + nonce + time.time_ns())`. Response = `HMAC(nonce, challenge + statement)`. Nonce is public. Non-serialisable lambda predicates. |
| **Status** | Replaced by `acso/crypto/zkp/`. Will be deleted in Phase 3. |

### `crypto/selective_disclosure.py`
| Property | Value |
|----------|-------|
| **Purpose** | v1 SD implementation — DEFECTIVE |
| **Defects** | `"verifiable": True` hardcoded (line 101). Salt never transmitted. `_attribute_hashes` computed but never read. `disease` not in ALWAYS_REDACT. |
| **Status** | Being replaced by `acso/crypto/selective_disclosure/`. Will be deleted in Phase 3. |

### `crypto/dp.py`
| Property | Value |
|----------|-------|
| **Purpose** | v1 DP implementation — DEFECTIVE |
| **Defects** | `random.uniform()` (not CSPRNG, line 35). `global_epsilon × fields_touched` (wrong composition, line 113). Fresh sanitizer per call (no budget state, line 233 of engine). `disease` policy is "generalise" not "suppress". |
| **Status** | Being replaced by `acso/privacy/mechanisms.py` + `ledger.py`. Will be deleted in Phase 3. |

### `orchestration/acso_engine.py`
| Property | Value |
|----------|-------|
| **Purpose** | v1 orchestration engine — DEFECTIVE |
| **Defects** | Runtime import inside method (line 76). Hardcoded fallback ZKP statements (line 184). Hardcoded `issuer="HospitalAgent"`, `subject_id="patient-001"` (lines 211–214). Fresh DPSanitizer per call (line 233). PLAIN mode sensitive set omits "disease". Three separate audit systems. Accepts `zkp_statements`. |
| **Status** | Being replaced by `acso/orchestration/pipeline.py`. Will be deleted in Phase 3. |

### `orchestration/policy_engine.py`
| Property | Value |
|----------|-------|
| **Purpose** | v1 policy engine — DEFECTIVE |
| **Defects** | `HIPAA-Basic.max_risk_allowed = 100` (dead code; scores cap at 100 so ceiling never fires). `disease` missing from `forbidden_attributes`. |
| **Status** | Being replaced. Will be deleted in Phase 3. |

### `orchestration/risk_analyzer.py`
| Property | Value |
|----------|-------|
| **Purpose** | v1 risk analyzer — DEFECTIVE |
| **Defects** | Accepts `sensitivity_hint` (BLOCKER 07). `requester_trusted` defaults `True` (BLOCKER 06). No CRITICAL risk level. Four-value inconsistent SENSITIVE_ATTRIBUTES. |
| **Status** | Being replaced. Will be deleted in Phase 3. |

### `orchestration/strategy_selector.py`
| Property | Value |
|----------|-------|
| **Purpose** | v1 strategy selector |
| **Status** | Not particularly defective; being replaced anyway. Will be deleted in Phase 3. |

### `protocol/message_format.py`
| Property | Value |
|----------|-------|
| **Purpose** | v1 `AgentRequest` with `sensitivity_hint` field |
| **Status** | Replaced by `acso/message/format.py`. Will be deleted in Phase 3. |

### `protocol/mcp_a2a_layer.py`
| Property | Value |
|----------|-------|
| **Purpose** | v1 message channel with its own `_message_log` audit system |
| **Status** | Not modified. Will be deleted in Phase 3. |

### `demo/run_demo.py`
| Property | Value |
|----------|-------|
| **Purpose** | v1 demo — runnable but DEFECTIVE |
| **Defects** | Manually engineers data subsets to force specific strategies. Lines 178–185: unconditional `print("[OK]...")` regardless of outcome. Late imports inside function bodies. |
| **Status** | Being replaced by `acso/demo/run_demo.py`. Will be deleted in Phase 3. |

---

## Test Files

### `tests/__init__.py`
Package marker.

### `tests/conftest.py`
| Property | Value |
|----------|-------|
| **Purpose** | Shared pytest fixtures |
| **Approx LOC** | 82 |
| **Fixtures** | `randomness`, `session_id`, `zkp_protocol`, `zkp_verifier`, `fresh_nonce` |
| **Constants** | `FULL_PATIENT_RECORD`, `MINIMAL_PATIENT_RECORD` |
| **Scope** | All fixtures are function-scoped (critical: prevents nonce-set contamination between tests) |
| **Status** | ✅ Complete |

### `tests/unit/__init__.py`, `tests/unit/crypto/__init__.py`, `tests/adversarial/__init__.py`
Package markers.

### `tests/unit/crypto/test_zkp_protocol.py`
| Property | Value |
|----------|-------|
| **Purpose** | Unit tests for `ZKPProtocol` |
| **Approx LOC** | 305 |
| **Tests** | 19 |
| **Coverage** | Commitment determinism, nonce sensitivity, field lengths, prover_key isolation, sensitive value exclusion, serialisation roundtrip, statement sensitivity, error conditions |
| **Status** | ✅ 19/19 passing |

### `tests/unit/crypto/test_zkp_verifier.py`
| Property | Value |
|----------|-------|
| **Purpose** | Unit tests for `ZKPVerifier` |
| **Approx LOC** | 264 |
| **Tests** | 12 |
| **Coverage** | U-VER-01 through U-VER-09 + edge cases. All tampering scenarios, replay, wrong key, false-result proof. |
| **Status** | ✅ 12/12 passing |

### `tests/unit/crypto/test_zkp_predicates.py`
| Property | Value |
|----------|-------|
| **Purpose** | Unit tests for all 5 predicate classes and factory |
| **Approx LOC** | 180 |
| **Tests** | 17 |
| **Coverage** | All predicate evaluate/required_keys, age=18 boundary, custom categories, factory error, `EligibilityCheck ∩ ALWAYS_PROTECT = ∅` |
| **Status** | ✅ 17/17 passing |

### `tests/unit/crypto/test_sd_types.py`
| Property | Value |
|----------|-------|
| **Purpose** | Unit tests for `OpeningProof` and `SDPresentation` |
| **Approx LOC** | 145 |
| **Tests** | 15 |
| **Coverage** | T-SD-TYPE-01 through 15: OpeningProof validation (commitment/salt lengths, short values rejected), round-trip `to_dict()`/`from_dict()`. SDPresentation defaults, round-trip, `disclosed_count`/`redacted_count` properties. |
| **Status** | ✅ 15/15 passing |

### `tests/unit/crypto/test_sd_commitment.py`
| Property | Value |
|----------|-------|
| **Purpose** | Unit tests for `generate_salt`, `compute_commitment`, `verify_commitment` |
| **Approx LOC** | 230 |
| **Tests** | 21 |
| **Coverage** | T-SD-COM-01 through 17 + cross-type: salt length/uniqueness (100 calls), canonical JSON determinism, commitment determinism/distinctness per salt/key/value, 64-hex output, error rejection, bool vs int, None, list, float. |
| **Status** | ✅ 21/21 passing |

### `tests/unit/crypto/test_sd_engine.py`
| Property | Value |
|----------|-------|
| **Purpose** | Unit tests for `SelectiveDisclosureEngine` |
| **Approx LOC** | 400 |
| **Tests** | 21 |
| **Coverage** | U-SD-01 through 21: salt in every proof, disease never disclosed, all ALWAYS_PROTECT absent, forbidden_attributes, schema restriction, redaction reasons, no-schema mode, proof key/issuer matching, unique salts, UUID vc_id, empty credential, raises on empty task/requester, timestamp. |
| **Status** | ✅ 21/21 passing |

### `tests/unit/crypto/test_sd_verifier.py`
| Property | Value |
|----------|-------|
| **Purpose** | Unit tests for `SDVerifier` + 3 engine→verifier integration tests |
| **Approx LOC** | 420 |
| **Tests** | 23 |
| **Coverage** | U-SDV-01 through 20 + integration: valid presentation, tampered value, tampered salt, missing proof, no hardcoded `"verifiable": True` (source inspection), empty presentation, multi-attr, malformed salt, `verify_single`, statelessness, attribute-key binding (anti-swap), value types. |
| **Status** | ✅ 23/23 passing |
| **Notes** | U-SDV-05 uses `inspect.getsource()` to assert the literal string `'"verifiable": True'` does not appear in the verifier module — directly tests BLOCKER 02 defect pattern. |

### `tests/adversarial/test_forged_proofs.py`
| Property | Value |
|----------|-------|
| **Purpose** | Adversarial ZKP forgery and replay tests |
| **Approx LOC** | 247 |
| **Tests** | 7 |
| **Coverage** | A-FOR-01 through A-FOR-05, replay of valid proof |
| **Status** | ✅ 7/7 passing |
| **Notes** | A-FOR-05 (line 210) uses 2-arg HMAC (missing `json(result)`) — inconsistent with current protocol but test still passes because wrong signing key causes failure. Minor inconsistency. |

---

## Configuration Files

### `pytest.ini`
| Property | Value |
|----------|-------|
| **Purpose** | pytest configuration |
| **Content** | `testpaths = tests`, `python_files = test_*.py`, `addopts = -v --tb=short`, `log_level = WARNING` |
| **Status** | ✅ Complete |

---

## Not Yet Created

| Path | Purpose |
|------|---------|
| `configs/policies/regulations/hipaa.yaml` | HIPAA regulation policy |
| `configs/policies/domains/medical.yaml` | Medical domain policy |
| `configs/policies/domains/financial.yaml` | Financial domain policy |
| `configs/policies/domains/legal.yaml` | Legal domain policy |
| `configs/policies/domains/generic.yaml` | Generic domain |
| `configs/policies/domains/generic_insurance.yaml` | Insurance-specific domain |
| `configs/risk_config.yaml` | Task base scores, attribute modifiers, thresholds |
| `configs/strategy_config.yaml` | 5×5 risk×trust strategy table |
| `configs/epsilon_config.yaml` | Per-field DP mechanism, epsilon, sensitivity |
| `configs/trust_config.yaml` | Tier thresholds, score mutations, decay |
| `configs/audit_config.yaml` | Genesis hash, output path |
| `configs/replay_config.yaml` | Clock-skew window, storage backend |
| `configs/experiments/seed.yaml` | Master seed, research_mode flag |
| `experiments/scenarios/patient_record.yaml` | Canonical demo patient record |
| (All missing `acso/` modules) | See IMPLEMENTATION_TRACKER.md |

---

## Webapp — `webapp/`

### Backend (`webapp/backend/app/`)

| File | Purpose | Status |
|------|---------|--------|
| `core/config.py` | Pydantic Settings with ACSO_ env prefix | ✅ |
| `core/logging.py` | Structured logging + AuditLogger singleton | ✅ |
| `core/exceptions.py` | HTTP-mapped exception hierarchy + NotImplementedYetError | ✅ |
| `models/base.py` | ACSORootModel, IdentifiedModel, APIResponse, PaginatedResponse | ✅ |
| `models/user.py` | User, UserRole, LoginRequest, TokenResponse | ✅ |
| `models/credential.py` | Credential, CredentialType, CredentialSummary, Identity | ✅ |
| `models/verification.py` | VerificationRequest, VerificationResult, VerificationMode | ✅ |
| `models/policy.py` | DisclosurePolicy, PolicyDomain, PolicyRegulation | ✅ |
| `models/trust.py` | TrustScore, TrustTier, score_to_tier(), TrustMutation | ✅ |
| `models/privacy.py` | PrivacyBudget, BudgetEntry, DPMechanism, FieldPolicy | ✅ |
| `models/audit.py` | AuditEvent, AuditEventType (30 types), AuditFilter | ✅ |
| `storage/repository.py` | InMemoryRepository[T], RepositoryRegistry, get_repository() | ✅ |
| `security/auth.py` | Mock auth, hmac.compare_digest, create_access_token | ✅ |
| `zkp/interfaces.py` | ZKPProverInterface ABC + ZKPServiceStub (raises 501) | ✅ |
| `privacy/interfaces.py` | PrivacySanitizerInterface ABC + PrivacyServiceStub | ✅ |
| `trust/interfaces.py` | TrustEngineInterface ABC + TrustEngineStub (PROVISIONAL default) | ✅ |
| `audit/engine.py` | AuditEngine (hash-chained SHA-256, genesis="0"×64) | ✅ |
| `services/auth_service.py` | Login, token validation | ✅ |
| `services/credential_service.py` | CRUD via repository | ✅ |
| `services/verification_service.py` | process() → NotImplementedYetError (Phase 3) | ✅ |
| `services/policy_service.py` | evaluate() → NotImplementedYetError (Phase 3) | ✅ |
| `services/trust_service.py` | mutate() → NotImplementedYetError (Phase 3) | ✅ |
| `services/privacy_service.py` | sanitize() → NotImplementedYetError (Phase 2) | ✅ |
| `services/audit_service.py` | list_events(), stats(), verify_integrity() | ✅ |
| `api/router.py` | APIRouter(prefix="/api/v1") mounting 8 sub-routers | ✅ |
| `api/deps.py` | require_auth(), get_*_service() factories | ✅ |
| `api/middleware/error_handler.py` | ACSORootAPIError → JSONResponse mapping | ✅ |
| `api/routes/auth.py` | POST /auth/login, GET /auth/me, POST /auth/logout | ✅ |
| `api/routes/verification.py` | CRUD + /process endpoint | ✅ |
| `api/routes/credentials.py` | CRUD + /revoke | ✅ |
| `api/routes/policies.py` | CRUD + /evaluate | ✅ |
| `api/routes/trust.py` | GET /trust/, /summary, /{agent_id} | ✅ |
| `api/routes/privacy.py` | GET /privacy/budgets, /{subject_id} | ✅ |
| `api/routes/audit.py` | GET /audit/, /stats, /integrity | ✅ |
| `api/routes/system.py` | GET /system/health, /status, /config | ✅ |
| `main.py` | create_app() with lifespan, CORS, middleware, routes | ✅ |

### Frontend (`webapp/frontend/src/`)

| File | Purpose | Status |
|------|---------|--------|
| `main.tsx` | React 18 entry, providers | ✅ |
| `App.tsx` | BrowserRouter + 18 routes + ProtectedRoute | ✅ |
| `types/index.ts` | All shared TypeScript types | ✅ |
| `context/ThemeContext.tsx` | light/dark/system + localStorage persist | ✅ |
| `context/AuthContext.tsx` | User + token state + localStorage persist | ✅ |
| `hooks/useApi.ts` | Generic data-fetching hook with refetch | ✅ |
| `utils/api.ts` | Typed API client (auth, verification, trust, etc.) | ✅ |
| `components/layout/Layout.tsx` | Sidebar + TopNav wrapper | ✅ |
| `components/layout/Sidebar.tsx` | Dark sidebar with grouped nav, 15 links | ✅ |
| `components/layout/TopNav.tsx` | Theme toggle, notifications, user menu | ✅ |
| `components/ui/Badge.tsx` | Badge, SecurityModeBadge, TrustTierBadge, RiskLevelBadge | ✅ |
| `components/ui/Button.tsx` | 4 variants, 3 sizes, loading state | ✅ |
| `components/ui/Card.tsx` | Card, CardHeader, CardTitle | ✅ |
| `components/ui/StatusIndicator.tsx` | active/stub/memory/error dot + label | ✅ |
| `components/ui/LoadingSpinner.tsx` | Inline or full-page spinner | ✅ |
| `components/ui/Alert.tsx` | info/success/warning/error with close | ✅ |
| `components/ui/EmptyState.tsx` | Icon + title + description + optional action | ✅ |
| `components/ui/MetricCard.tsx` | Value + trend + accent colour | ✅ |
| `components/ui/PageHeader.tsx` | Title + badge + description + actions | ✅ |
| `pages/Login.tsx` | Mock auth form, dev hint banner | ✅ |
| `pages/Dashboard.tsx` | Metrics, system status, trust overview, recent verifications | ✅ |
| `pages/TrustEngine.tsx` | Tier thresholds, agent list, design notes | ✅ |
| `pages/VerificationRequests.tsx` | Mode legend, request table | ✅ |
| `pages/SelectiveDisclosure.tsx` | Key concepts, planned architecture, BLOCKER 02 notice | ✅ |
| `pages/ZeroKnowledgeProofs.tsx` | Protocol steps, interfaces, proof records | ✅ |
| `pages/CredentialManagement.tsx` | Credential types, CRUD, medical data warning | ✅ |
| `pages/PolicyEngine.tsx` | Domains, regulations, policy list | ✅ |
| `pages/DifferentialPrivacy.tsx` | Mechanisms, budget accounting, budget list | ✅ |
| `pages/PrivacyLedger.tsx` | Ledger interface, design notes, entry list | ✅ |
| `pages/AuditLogs.tsx` | Chain integrity indicator, event table | ✅ |
| `pages/Experiments.tsx` | Planned experiments table, results placeholder | ✅ |
| `pages/Benchmarks.tsx` | Planned benchmarks table, results placeholder | ✅ |
| `pages/Documentation.tsx` | Doc file cards, design decisions, constraints | ✅ |
| `pages/SystemConfig.tsx` | Active settings, subsystem status, env var reference | ✅ |
| `pages/DeveloperTools.tsx` | Endpoint health checker, quick references | ✅ |
| `pages/Profile.tsx` | User account info | ✅ |
| `pages/Settings.tsx` | Theme picker, prototype notice | ✅ |
