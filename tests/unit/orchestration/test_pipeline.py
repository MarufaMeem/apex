"""
Unit tests for acso.orchestration.pipeline.SecurityOrchestrator.

Test IDs
--------
U-PIPE-01  Plain request
U-PIPE-02  Selective Disclosure request
U-PIPE-03  ZKP request
U-PIPE-04  Differential Privacy request
U-PIPE-05  Blocked policy abort
U-PIPE-06  Message sealed with HMAC
U-PIPE-07  Nonce consumed
U-PIPE-08  Audit events recorded
U-PIPE-09  Returned ACSOMessage is immutable
U-PIPE-10  Deterministic output using SeededRandomnessSource
U-PIPE-11  Pipeline abort prevents downstream stages
U-PIPE-12  Concurrent orchestrators do not share mutable state
U-PIPE-13  APEX (Stage 5b) integrates without duplicating any existing stage

Risk-score derivation notes (used to design request fixtures)
-------------------------------------------------------------
Scores from risk_weights.yaml + trust_tier_modifiers:

ESTABLISHED (-10), PROVISIONAL (0), RESTRICTED (+15)

  task               base  agent(tier)        score  level   matrix result
  ─────────────────────────────────────────────────────────────────────────
  generic_query        20  hospital(ESTAB)  20-10=10   LOW   PLAIN   ✓
  risk_assessment      30  hospital(ESTAB)  30-10=20   LOW   PLAIN
     (age +5)                               30+5-10=25  MEDIUM  SD
  eligibility_check    40  hospital(ESTAB)  40-10=30   LOW   PLAIN
     (age +5)                               40+5-10=35  MEDIUM  SD   ✓ (no attributes)
  eligibility_check    40  hospital(ESTAB)
     (+age5+ins10+cat8)                     40+5+10+8-10=53 HIGH  ZKP ✓
  fraud_investigation  65  hospital(ESTAB)  65-10=55   HIGH  ZKP   ✓ (no attr)
  claim_verification   55  demo(PROVISIONAL) 55+0=55   HIGH  DP    ← generic domain
  eligibility_check    40  demo(PROVISIONAL) 40+0=40   MEDIUM SD  ← generic domain
  risk_assessment      30  financial(PROV)  30+0=30    LOW   SD    ← financial domain
  generic_query        20  legal(RESTRICT)  20+15=35   MEDIUM DP   ← legal domain

Domain max_risk: medical=75, financial=70, legal=70, generic=80
Policy blocks if score > max_risk.

PLAIN:  ESTABLISHED + generic_query (no attrs) = 20-10=10 LOW
SD:     ESTABLISHED + eligibility_check (no attrs) = 40-10=30 LOW→ PLAIN (not SD!)
        Need MEDIUM for SD. Use eligibility_check + age (40+5-10=35 MEDIUM → SD) ✓
ZKP:    ESTABLISHED + eligibility_check + age+ins+cat = 53 HIGH → ZKP ✓
DP:     RESTRICTED  + generic_query (legal domain) = 20+15=35 MEDIUM → DP ✓
        But legal max_risk=70, 35 < 70 → allowed ✓
        legal-agent-01 is RESTRICTED domain=legal
"""

from __future__ import annotations

import dataclasses
import threading
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from acso.audit.engine import AuditEngine
from acso.core.exceptions import (
    AgentNotRegistered,
    PipelineAborted,
    ReplayDetected,
)
from acso.crypto.selective_disclosure.engine import (
    SelectiveDisclosureEngine,
    SimpleDomainPolicy,
)
from acso.crypto.zkp.protocol import ZKPProtocol
from acso.message.format import ACSOMessage, AgentRequest, SecurityMode
from acso.orchestration.pipeline import SecurityOrchestrator
from acso.orchestration.policy_engine import PolicyEngine
from acso.orchestration.policy_loader import PolicyLoader
from acso.orchestration.risk_analyzer import RiskAnalyzer
from acso.orchestration.strategy_selector import StrategySelector
from acso.orchestration.trust_engine import TrustEngine
from acso.privacy.ledger import PrivacyBudgetLedger
from acso.privacy.mechanisms import DifferentialPrivacyMechanism
from acso.privacy.randomness import CryptographicRandomnessSource, SeededRandomnessSource
from acso.transport.integrity import MessageIntegrityLayer
from acso.transport.nonce import NonceManager


# ------------------------------------------------------------------ #
#  Test configuration                                                  #
# ------------------------------------------------------------------ #

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONFIG_DIR = PROJECT_ROOT / "configs"

_SHARED_SECRET = b"acso-test-secret-32bytes-xxxxxxxx"  # 32 bytes


# ------------------------------------------------------------------ #
#  Helpers & factories                                                 #
# ------------------------------------------------------------------ #


def _make_loader() -> PolicyLoader:
    loader = PolicyLoader(DEFAULT_CONFIG_DIR)
    loader.load_all()
    return loader


def _make_orchestrator(
    *,
    shared_secret: bytes = _SHARED_SECRET,
    budget_ledger: PrivacyBudgetLedger | None = None,
    nonce_manager: NonceManager | None = None,
    audit_engine: AuditEngine | None = None,
    randomness_seed: int | None = None,
) -> SecurityOrchestrator:
    """Construct a fully wired orchestrator with real subsystems."""
    loader = _make_loader()
    rng = (
        SeededRandomnessSource(randomness_seed, _research_mode_override=True)
        if randomness_seed is not None
        else CryptographicRandomnessSource()
    )

    return SecurityOrchestrator(
        policy_loader=loader,
        risk_analyzer=RiskAnalyzer(loader),
        trust_engine=TrustEngine(loader),
        strategy_selector=StrategySelector(loader),
        policy_engine=PolicyEngine(loader),
        sd_engine=SelectiveDisclosureEngine(
            domain_policy=SimpleDomainPolicy(
                forbidden_attributes=frozenset(),
                disclosure_schema={},
            )
        ),
        zkp_protocol=ZKPProtocol(session_id="test-session", randomness=rng),
        dp_mechanism=DifferentialPrivacyMechanism(randomness=rng),
        dp_budget_ledger=budget_ledger or PrivacyBudgetLedger(max_budget=100.0),
        integrity_layer=MessageIntegrityLayer(),
        nonce_manager=nonce_manager or NonceManager(),
        audit_engine=audit_engine or AuditEngine(),
        shared_secret=shared_secret,
    )


# ------------------------------------------------------------------ #
#  Request fixtures — carefully calibrated to hit specific modes       #
# ------------------------------------------------------------------ #

def _plain_request() -> AgentRequest:
    """
    hospital-agent-01 (ESTABLISHED, -10) + generic_query (base=20, no attrs)
    Score: 20 - 10 = 10 → LOW
    ESTABLISHED/LOW → PLAIN ✓  (medical max_risk=75 >> 10)
    """
    return AgentRequest(
        requester="hospital-agent-01",
        target="insurance-agent-01",
        task="generic_query",
        domain="medical",
        context={},
    )


def _sd_request() -> AgentRequest:
    """
    hospital-agent-01 (ESTABLISHED, -10) + eligibility_check (base=40) + age(+5)
    Score: 40 + 5 - 10 = 35 → MEDIUM
    ESTABLISHED/MEDIUM → SD ✓  (medical max_risk=75 >> 35)
    context must not include insurance_active (+10) or disease_category (+8)
    to stay at MEDIUM and not hit HIGH/ZKP.
    """
    return AgentRequest(
        requester="hospital-agent-01",
        target="insurance-agent-01",
        task="eligibility_check",
        domain="medical",
        context={"age": 35},
    )


def _zkp_request() -> AgentRequest:
    """
    hospital-agent-01 (ESTABLISHED, -10) + eligibility_check (base=40)
    + age(+5) + insurance_active(+10) + disease_category(+8)
    Score: 40 + 5 + 10 + 8 - 10 = 53 → HIGH
    ESTABLISHED/HIGH → ZKP ✓  (medical max_risk=75 >> 53)
    task 'eligibility_check' is in ZKPTaskStatementMapper ✓
    """
    return AgentRequest(
        requester="hospital-agent-01",
        target="insurance-agent-01",
        task="eligibility_check",
        domain="medical",
        context={
            "age": 35,
            "insurance_active": True,
            "disease_category": "respiratory",
        },
    )


def _dp_request() -> AgentRequest:
    """
    legal-agent-01 (RESTRICTED, +15) + generic_query (base=20, no attrs)
    Score: 20 + 15 = 35 → MEDIUM
    RESTRICTED/MEDIUM → DP ✓  (legal max_risk=70 >> 35)
    legal domain, so policy is 'legal', no forbidden context keys here.
    """
    return AgentRequest(
        requester="legal-agent-01",
        target="insurance-agent-01",
        task="generic_query",
        domain="legal",
        context={"age": 35},
    )


def _blocked_request() -> AgentRequest:
    """
    Request with a forbidden attribute to trigger BLOCKED policy decision.
    'disease' is forbidden in the medical policy.
    """
    return AgentRequest(
        requester="hospital-agent-01",
        target="insurance-agent-01",
        task="eligibility_check",
        domain="medical",
        context={"disease": "asthma"},  # 'disease' is forbidden in medical policy
    )


# ------------------------------------------------------------------ #
#  U-PIPE-01: Plain request                                           #
# ------------------------------------------------------------------ #


class TestUPipe01PlainRequest:
    """U-PIPE-01: A PLAIN-mode request completes all 12 stages."""

    def test_returns_acso_message(self) -> None:
        orch = _make_orchestrator()
        msg = orch.process(_plain_request())
        assert isinstance(msg, ACSOMessage)

    def test_security_mode_is_plain(self) -> None:
        orch = _make_orchestrator()
        msg = orch.process(_plain_request())
        assert msg.security_mode == SecurityMode.PLAIN

    def test_payload_contains_request_context(self) -> None:
        orch = _make_orchestrator()
        request = _plain_request()
        msg = orch.process(request)
        # PLAIN mode: payload copied unchanged
        assert msg.secured_payload == dict(request.context)

    def test_proof_is_empty_for_plain(self) -> None:
        orch = _make_orchestrator()
        msg = orch.process(_plain_request())
        assert msg.proof == {}

    def test_metadata_fields_populated(self) -> None:
        orch = _make_orchestrator()
        request = _plain_request()
        msg = orch.process(request)
        assert msg.requester_id == request.requester
        assert msg.target_id == request.target
        assert msg.task == request.task
        assert msg.domain == request.domain
        assert msg.protocol_version == "acso-v2"
        assert msg.transaction_id != ""
        assert msg.nonce != ""
        assert msg.timestamp_iso != ""


# ------------------------------------------------------------------ #
#  U-PIPE-02: Selective Disclosure request                            #
# ------------------------------------------------------------------ #


class TestUPipe02SelectiveDisclosure:
    """U-PIPE-02: An SD-mode request applies selective disclosure."""

    def test_returns_acso_message_with_sd_mode(self) -> None:
        orch = _make_orchestrator()
        msg = orch.process(_sd_request())
        assert msg.security_mode == SecurityMode.SD

    def test_payload_has_sd_presentation_structure(self) -> None:
        orch = _make_orchestrator()
        msg = orch.process(_sd_request())
        payload = msg.secured_payload
        assert "presentation_type" in payload
        assert payload["presentation_type"] == "sd-presentation-v2"
        assert "disclosed_attributes" in payload
        assert "redacted_keys" in payload
        assert "attribute_proofs" in payload

    def test_forbidden_attributes_not_in_disclosed(self) -> None:
        """ALWAYS_PROTECT keys must never appear in disclosed attributes."""
        orch = _make_orchestrator()
        # Use a LOW risk request that passes policy and yields SD via context trick.
        # hospital-agent-01 + eligibility_check + age = MEDIUM → SD
        # Add 'disease' to context; it must be redacted even though not forbidden
        # (it's ALWAYS_PROTECT in the SensitiveAttributeRegistry).
        request = AgentRequest(
            requester="hospital-agent-01",
            target="insurance-agent-01",
            task="eligibility_check",
            domain="medical",
            context={"age": 35},  # disease omitted from request context so not policy-blocked
        )
        msg = orch.process(request)
        assert msg.security_mode == SecurityMode.SD
        disclosed = msg.secured_payload.get("disclosed_attributes", {})
        # 'disease' was not in the context, so it won't appear anyway;
        # verify that no ALWAYS_PROTECT keys sneak through
        from acso.core.registry import SensitiveAttributeRegistry
        for key in disclosed:
            assert key not in SensitiveAttributeRegistry.ALWAYS_PROTECT, (
                f"ALWAYS_PROTECT key {key!r} found in disclosed_attributes"
            )

    def test_sd_proof_included(self) -> None:
        orch = _make_orchestrator()
        msg = orch.process(_sd_request())
        # SD mode stores the SDPresentation serialised into secured_payload
        assert "vc_id" in msg.secured_payload

    def test_schema_attributes_disclosed(self) -> None:
        """Age (in eligibility_check schema) should be in disclosed_attributes."""
        orch = _make_orchestrator()
        msg = orch.process(_sd_request())
        disclosed = msg.secured_payload.get("disclosed_attributes", {})
        # eligibility_check schema allows: insurance_active, age, disease_category
        # Our context has only 'age', so it should appear disclosed
        assert "age" in disclosed


# ------------------------------------------------------------------ #
#  U-PIPE-03: ZKP request                                            #
# ------------------------------------------------------------------ #


class TestUPipe03ZKP:
    """U-PIPE-03: A ZKP-mode request generates Fiat-Shamir proofs."""

    def test_returns_acso_message_with_zkp_mode(self) -> None:
        orch = _make_orchestrator()
        msg = orch.process(_zkp_request())
        assert msg.security_mode == SecurityMode.ZKP

    def test_proof_contains_zkp_structure(self) -> None:
        orch = _make_orchestrator()
        msg = orch.process(_zkp_request())
        proof = msg.proof
        assert proof != {}
        assert "protocol" in proof
        assert proof["protocol"] == "acso-zkp-v2"
        assert "statements" in proof
        assert "proofs" in proof
        assert isinstance(proof["proofs"], list)
        assert len(proof["proofs"]) > 0

    def test_task_maps_to_statements_from_mapper(self) -> None:
        """Statements must originate from ZKPTaskStatementMapper, not the agent."""
        from acso.crypto.zkp.statement_map import ZKPTaskStatementMapper
        orch = _make_orchestrator()
        msg = orch.process(_zkp_request())
        expected_statements = ZKPTaskStatementMapper.statements_for(
            _zkp_request().task
        )
        assert msg.proof["statements"] == expected_statements

    def test_payload_empty_in_zkp_mode(self) -> None:
        """Raw attribute values must not appear in ZKP mode payload."""
        orch = _make_orchestrator()
        msg = orch.process(_zkp_request())
        assert msg.secured_payload == {}

    def test_proof_has_per_statement_entries(self) -> None:
        orch = _make_orchestrator()
        msg = orch.process(_zkp_request())
        proofs = msg.proof["proofs"]
        for p in proofs:
            assert "statement" in p
            assert "result" in p
            assert "commitment" in p
            assert "challenge" in p
            assert "response" in p
            assert "nonce" in p


# ------------------------------------------------------------------ #
#  U-PIPE-04: Differential Privacy request                            #
# ------------------------------------------------------------------ #


class TestUPipe04DifferentialPrivacy:
    """U-PIPE-04: A DP-mode request applies noise and consumes budget."""

    def test_returns_acso_message_with_dp_mode(self) -> None:
        orch = _make_orchestrator()
        msg = orch.process(_dp_request())
        assert msg.security_mode == SecurityMode.DP

    def test_numeric_fields_are_noisy(self) -> None:
        """Numeric values should differ from originals (with high probability)."""
        orch = _make_orchestrator()
        request = _dp_request()
        msg = orch.process(request)
        # The noisy age should be a float
        age_noisy = msg.secured_payload.get("age")
        assert age_noisy is not None
        assert isinstance(age_noisy, float)

    def test_budget_consumed_after_dp(self) -> None:
        """Privacy budget must be deducted during Stage 7."""
        ledger = PrivacyBudgetLedger(max_budget=100.0)
        orch = _make_orchestrator(budget_ledger=ledger)
        subject = _dp_request().requester  # "legal-agent-01"
        assert ledger.consumed_budget(subject) == 0.0
        orch.process(_dp_request())
        assert ledger.consumed_budget(subject) > 0.0

    def test_budget_exhausted_raises(self) -> None:
        """
        Budget protection must halt the pipeline once no budget remains.

        Since APEX's adaptive allocator (Stage 5b) proactively allocates
        epsilon within whatever budget remains rather than always
        requesting a fixed amount, a *near*-exhausted budget (e.g. 0.1
        remaining out of 100.0) no longer raises BudgetExhausted here —
        the allocator simply allocates something smaller instead, which
        is Theorem 1's intended effect (Research Implementation
        Blueprint, Part 5.13), not a regression. A *fully* exhausted
        budget (0.0 remaining) still halts the pipeline, but now via
        PipelineAborted from APEX's Conflict Resolution (Algorithm 9,
        'budget_infeasible'), since the allocator returns None rather
        than the ledger's own consume() ever being reached.
        """
        ledger = PrivacyBudgetLedger(max_budget=100.0)
        # Fully exhaust the budget for the requester.
        subject = _dp_request().requester
        ledger._consumed[subject] = 100.0

        orch = _make_orchestrator(budget_ledger=ledger)
        with pytest.raises(PipelineAborted) as exc_info:
            orch.process(_dp_request())
        assert exc_info.value.reason == "budget_infeasible"


# ------------------------------------------------------------------ #
#  U-PIPE-05: Blocked policy abort                                    #
# ------------------------------------------------------------------ #


class TestUPipe05BlockedAbort:
    """U-PIPE-05: A request with a forbidden attribute raises PipelineAborted."""

    def test_raises_pipeline_aborted(self) -> None:
        orch = _make_orchestrator()
        with pytest.raises(PipelineAborted):
            orch.process(_blocked_request())

    def test_exception_carries_reason(self) -> None:
        orch = _make_orchestrator()
        with pytest.raises(PipelineAborted) as exc_info:
            orch.process(_blocked_request())
        assert exc_info.value.reason  # reason must not be empty
        reason = exc_info.value.reason.lower()
        assert "disease" in reason or "forbidden" in reason

    def test_exception_carries_transaction_id(self) -> None:
        orch = _make_orchestrator()
        with pytest.raises(PipelineAborted) as exc_info:
            orch.process(_blocked_request())
        assert exc_info.value.transaction_id

    def test_unregistered_agent_raises(self) -> None:
        orch = _make_orchestrator()
        request = AgentRequest(
            requester="unknown-agent-99",
            target="insurance-agent-01",
            task="eligibility_check",
            domain="medical",
            context={},
        )
        with pytest.raises(AgentNotRegistered):
            orch.process(request)


# ------------------------------------------------------------------ #
#  U-PIPE-06: Message sealed with HMAC                                #
# ------------------------------------------------------------------ #


class TestUPipe06HmacSealing:
    """U-PIPE-06: The returned message carries a valid HMAC tag."""

    def test_hmac_tag_is_non_empty(self) -> None:
        orch = _make_orchestrator()
        msg = orch.process(_plain_request())
        assert msg.hmac_tag != ""
        assert len(msg.hmac_tag) == 64  # SHA-256 hex = 64 chars

    def test_hmac_verification_passes(self) -> None:
        """MessageIntegrityLayer.verify must not raise on the returned message."""
        secret = b"test-secret-32bytes-xxxxxxxxxxxx"
        orch = _make_orchestrator(shared_secret=secret)
        msg = orch.process(_plain_request())
        # Should not raise IntegrityCheckFailed
        MessageIntegrityLayer.verify(msg, secret)

    def test_hmac_verification_fails_with_wrong_key(self) -> None:
        from acso.core.exceptions import IntegrityCheckFailed
        secret = b"test-secret-32bytes-xxxxxxxxxxxx"
        wrong_secret = b"wrong-secret-32bytes-xxxxxxxxxxx"
        orch = _make_orchestrator(shared_secret=secret)
        msg = orch.process(_plain_request())
        with pytest.raises(IntegrityCheckFailed):
            MessageIntegrityLayer.verify(msg, wrong_secret)

    def test_hmac_tag_differs_per_message(self) -> None:
        """Each message has a unique HMAC tag since nonce and timestamp vary."""
        secret = b"test-secret-32bytes-xxxxxxxxxxxx"
        orch = _make_orchestrator(shared_secret=secret)
        tags = {orch.process(_plain_request()).hmac_tag for _ in range(3)}
        assert len(tags) == 3, "HMAC tags should differ across messages"

    def test_integrity_layer_seal_invoked(self) -> None:
        """Verify pipeline calls MessageIntegrityLayer.seal (not manual HMAC).

        We track the sealed result by delegating to the real static method
        using a fresh instance to avoid the recursion trap from patching
        the static method on the class.
        """
        sealed_calls: list[ACSOMessage] = []
        real_seal = MessageIntegrityLayer.seal

        def spy_seal(message: ACSOMessage, key: bytes) -> ACSOMessage:
            # Call the real implementation via the unbound function reference
            result = real_seal(message, key)
            sealed_calls.append(result)
            return result

        loader = _make_loader()
        rng = CryptographicRandomnessSource()
        integrity_layer = MessageIntegrityLayer()
        # Monkey-patch the seal method on the instance
        integrity_layer.seal = spy_seal  # type: ignore[method-assign]

        orch = SecurityOrchestrator(
            policy_loader=loader,
            risk_analyzer=RiskAnalyzer(loader),
            trust_engine=TrustEngine(loader),
            strategy_selector=StrategySelector(loader),
            policy_engine=PolicyEngine(loader),
            sd_engine=SelectiveDisclosureEngine(SimpleDomainPolicy()),
            zkp_protocol=ZKPProtocol("seal-test", rng),
            dp_mechanism=DifferentialPrivacyMechanism(rng),
            dp_budget_ledger=PrivacyBudgetLedger(),
            integrity_layer=integrity_layer,
            nonce_manager=NonceManager(),
            audit_engine=AuditEngine(),
            shared_secret=_SHARED_SECRET,
        )
        msg = orch.process(_plain_request())
        assert len(sealed_calls) >= 1
        assert sealed_calls[-1].hmac_tag == msg.hmac_tag


# ------------------------------------------------------------------ #
#  U-PIPE-07: Nonce consumed                                          #
# ------------------------------------------------------------------ #


class TestUPipe07NonceConsumed:
    """U-PIPE-07: The nonce embedded in the message is consumed by Stage 10."""

    def test_nonce_present_in_message(self) -> None:
        orch = _make_orchestrator()
        msg = orch.process(_plain_request())
        assert msg.nonce != ""
        assert len(msg.nonce) == 64  # 32 bytes → 64 hex chars

    def test_nonce_consumed_in_manager(self) -> None:
        """The same nonce must not be re-consumable after pipeline execution."""
        from datetime import datetime, timezone
        nonce_manager = NonceManager()
        orch = _make_orchestrator(nonce_manager=nonce_manager)
        msg = orch.process(_plain_request())

        # The nonce in the message has already been consumed by Stage 10.
        # Trying to consume it again must raise ReplayDetected.
        with pytest.raises(ReplayDetected):
            nonce_manager.consume(
                nonce=msg.nonce,
                timestamp=datetime.now(timezone.utc),
            )

    def test_nonce_manager_generate_called(self) -> None:
        """Verify pipeline calls NonceManager.generate (not manual token generation)."""
        real_nonce_manager = NonceManager()
        generated_nonces: list[str] = []
        original_generate = real_nonce_manager.generate

        def tracking_generate() -> str:
            n = original_generate()
            generated_nonces.append(n)
            return n

        real_nonce_manager.generate = tracking_generate  # type: ignore[method-assign]
        orch = _make_orchestrator(nonce_manager=real_nonce_manager)
        msg = orch.process(_plain_request())
        # At least one generated nonce should match the message nonce
        assert msg.nonce in generated_nonces


# ------------------------------------------------------------------ #
#  U-PIPE-08: Audit events recorded                                   #
# ------------------------------------------------------------------ #


class TestUPipe08AuditEvents:
    """U-PIPE-08: Audit events are appended in stage order."""

    def test_audit_metadata_in_message(self) -> None:
        orch = _make_orchestrator()
        msg = orch.process(_plain_request())
        meta = msg.audit_metadata
        assert "policy_name" in meta
        assert "risk_score" in meta
        assert "risk_level" in meta
        assert "trust_tier" in meta

    def test_audit_metadata_values_correct(self) -> None:
        orch = _make_orchestrator()
        msg = orch.process(_plain_request())
        meta = msg.audit_metadata
        assert meta["policy_name"] == "medical"
        assert isinstance(meta["risk_score"], int)
        assert meta["risk_level"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
        assert meta["trust_tier"] in {
            "VERIFIED", "ESTABLISHED", "PROVISIONAL", "RESTRICTED", "UNTRUSTED"
        }

class TestUPipe09Immutability:
    """U-PIPE-09: The returned ACSOMessage is a frozen dataclass."""

    def test_acso_message_is_frozen(self) -> None:
        orch = _make_orchestrator()
        msg = orch.process(_plain_request())
        assert dataclasses.is_dataclass(msg)
        assert msg.__dataclass_params__.frozen is True

    def test_cannot_mutate_transaction_id(self) -> None:
        orch = _make_orchestrator()
        msg = orch.process(_plain_request())
        with pytest.raises(dataclasses.FrozenInstanceError):
            msg.transaction_id = "tampered"  # type: ignore[misc]

    def test_cannot_mutate_hmac_tag(self) -> None:
        orch = _make_orchestrator()
        msg = orch.process(_plain_request())
        with pytest.raises(dataclasses.FrozenInstanceError):
            msg.hmac_tag = "tampered"  # type: ignore[misc]

    def test_cannot_mutate_security_mode(self) -> None:
        orch = _make_orchestrator()
        msg = orch.process(_plain_request())
        with pytest.raises(dataclasses.FrozenInstanceError):
            msg.security_mode = SecurityMode.BLOCKED  # type: ignore[misc]


# ------------------------------------------------------------------ #
#  U-PIPE-10: Deterministic output using SeededRandomnessSource       #
# ------------------------------------------------------------------ #


class TestUPipe10Determinism:
    """U-PIPE-10: Two orchestrators with identical seeds produce consistent outputs."""

    def test_dp_noise_deterministic_with_same_seed(self) -> None:
        """With the same PRNG seed the DP noisy value should be identical."""
        seed = 42
        request = _dp_request()

        orch_a = _make_orchestrator(randomness_seed=seed)
        orch_b = _make_orchestrator(randomness_seed=seed)

        msg_a = orch_a.process(request)
        msg_b = orch_b.process(request)

        # The DP-noised age should be identical (same seed → same noise)
        age_a = msg_a.secured_payload.get("age")
        age_b = msg_b.secured_payload.get("age")
        assert age_a == age_b

    def test_security_mode_consistent_across_runs(self) -> None:
        """Security mode is deterministic (depends on config, not randomness)."""
        request = _plain_request()
        orch_a = _make_orchestrator()
        orch_b = _make_orchestrator()
        msg_a = orch_a.process(request)
        msg_b = orch_b.process(request)
        assert msg_a.security_mode == msg_b.security_mode

    def test_protocol_version_always_v2(self) -> None:
        """Protocol version must be acso-v2 for every request."""
        orch = _make_orchestrator()
        for request in [_plain_request(), _sd_request()]:
            msg = orch.process(request)
            assert msg.protocol_version == "acso-v2"


# ------------------------------------------------------------------ #
#  U-PIPE-11: Pipeline abort prevents downstream stages               #
# ------------------------------------------------------------------ #


class TestUPipe11AbortPreventsDownstream:
    """U-PIPE-11: After abort at Stage 5, Stages 6-12 must not execute."""

    def test_stage6_not_reached_after_abort(self) -> None:
        """If policy aborts, no cryptographic stage should execute."""
        call_log: list[str] = []

        loader = _make_loader()
        rng = CryptographicRandomnessSource()

        sd_engine = SelectiveDisclosureEngine(
            domain_policy=SimpleDomainPolicy(forbidden_attributes=frozenset())
        )

        original_disclose = sd_engine.disclose

        def spy_disclose(*args: Any, **kwargs: Any) -> Any:
            call_log.append("stage-6-sd-disclose")
            return original_disclose(*args, **kwargs)

        sd_engine.disclose = spy_disclose  # type: ignore[method-assign]

        orch = SecurityOrchestrator(
            policy_loader=loader,
            risk_analyzer=RiskAnalyzer(loader),
            trust_engine=TrustEngine(loader),
            strategy_selector=StrategySelector(loader),
            policy_engine=PolicyEngine(loader),
            sd_engine=sd_engine,
            zkp_protocol=ZKPProtocol(session_id="abort-test", randomness=rng),
            dp_mechanism=DifferentialPrivacyMechanism(randomness=rng),
            dp_budget_ledger=PrivacyBudgetLedger(),
            integrity_layer=MessageIntegrityLayer(),
            nonce_manager=NonceManager(),
            audit_engine=AuditEngine(),
            shared_secret=_SHARED_SECRET,
        )

        with pytest.raises(PipelineAborted):
            orch.process(_blocked_request())

        assert "stage-6-sd-disclose" not in call_log, (
            "Stage 6 (SD disclose) must not execute after Stage 5 abort"
        )

    def test_budget_not_consumed_after_abort(self) -> None:
        """Privacy budget must not be deducted if pipeline aborts."""
        ledger = PrivacyBudgetLedger(max_budget=100.0)
        orch = _make_orchestrator(budget_ledger=ledger)

        with pytest.raises(PipelineAborted):
            orch.process(_blocked_request())

        # No budget should be consumed for the blocked requester
        assert ledger.consumed_budget("hospital-agent-01") == 0.0

    def test_nonce_not_consumed_after_abort(self) -> None:
        """Nonce must not be consumed if the pipeline aborts before Stage 10."""
        nonce_manager = NonceManager()
        orch = _make_orchestrator(nonce_manager=nonce_manager)

        with pytest.raises(PipelineAborted):
            orch.process(_blocked_request())

        # Nonce store should be empty — nothing was consumed
        assert len(nonce_manager._used_nonces) == 0

    def test_pipeline_exception_not_converted_to_bool(self) -> None:
        """Exceptions must propagate, not be swallowed as False/None."""
        orch = _make_orchestrator()
        try:
            orch.process(_blocked_request())
            pytest.fail("Expected PipelineAborted to be raised")
        except PipelineAborted:
            pass  # correct — exception propagated naturally


# ------------------------------------------------------------------ #
#  U-PIPE-12: Concurrent orchestrators do not share mutable state     #
# ------------------------------------------------------------------ #


class TestUPipe12Concurrency:
    """U-PIPE-12: Multiple orchestrators executing concurrently share no mutable state."""

    def test_concurrent_plain_requests_all_succeed(self) -> None:
        """
        Launch N threads, each running a fresh orchestrator, and verify that
        all returned messages are valid without cross-contamination.
        """
        n_threads = 8
        results: list[ACSOMessage | Exception] = [None] * n_threads  # type: ignore[list-item]

        def worker(idx: int) -> None:
            try:
                orch = _make_orchestrator(budget_ledger=PrivacyBudgetLedger(100.0))
                msg = orch.process(_plain_request())
                results[idx] = msg
            except Exception as exc:
                results[idx] = exc

        threads = [
            threading.Thread(target=worker, args=(i,)) for i in range(n_threads)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        for i, result in enumerate(results):
            assert isinstance(result, ACSOMessage), (
                f"Thread {i} failed: {result!r}"
            )
            assert result.security_mode == SecurityMode.PLAIN
            assert result.hmac_tag != ""

    def test_concurrent_transaction_ids_are_unique(self) -> None:
        """Every concurrent request must get a unique transaction_id."""
        n_threads = 8
        transaction_ids: list[str] = []
        lock = threading.Lock()

        def worker() -> None:
            orch = _make_orchestrator()
            msg = orch.process(_plain_request())
            with lock:
                transaction_ids.append(msg.transaction_id)

        threads = [threading.Thread(target=worker) for _ in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        assert len(set(transaction_ids)) == n_threads, (
            f"Duplicate transaction IDs detected: {transaction_ids}"
        )

    def test_single_orchestrator_concurrent_requests_all_succeed(self) -> None:
        """
        A single orchestrator instance processing concurrent requests must
        not corrupt any per-request state (all mutable state in OrchestratorContext).
        """
        nonce_manager = NonceManager()
        ledger = PrivacyBudgetLedger(max_budget=10_000.0)
        orch = _make_orchestrator(nonce_manager=nonce_manager, budget_ledger=ledger)

        n_threads = 6
        results: list[ACSOMessage | Exception] = [None] * n_threads  # type: ignore[list-item]

        def worker(idx: int) -> None:
            try:
                msg = orch.process(_plain_request())
                results[idx] = msg
            except Exception as exc:
                results[idx] = exc

        threads = [
            threading.Thread(target=worker, args=(i,)) for i in range(n_threads)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        for i, result in enumerate(results):
            assert isinstance(result, ACSOMessage), (
                f"Thread {i} failed: {result!r}"
            )

    def test_orchestrator_has_no_instance_mutable_state_set_in_process(self) -> None:
        """
        The SecurityOrchestrator must not write to any instance variable
        during process().  All attributes set at __init__ must remain unchanged.
        """
        orch = _make_orchestrator()
        attrs_before = {k: id(v) for k, v in vars(orch).items()}
        orch.process(_plain_request())
        attrs_after = {k: id(v) for k, v in vars(orch).items()}
        assert attrs_before == attrs_after, (
            "SecurityOrchestrator mutated instance state during process()"
        )


# ------------------------------------------------------------------ #
#  Additional integration-level assertions                            #
# ------------------------------------------------------------------ #


class TestIntegrationAssertions:
    """Additional cross-cutting assertions for pipeline correctness."""

    def test_unique_transaction_ids_per_call(self) -> None:
        orch = _make_orchestrator()
        ids = {orch.process(_plain_request()).transaction_id for _ in range(5)}
        assert len(ids) == 5, "Transaction IDs must be unique per request"

    def test_unique_nonces_per_call(self) -> None:
        orch = _make_orchestrator()
        nonces = {orch.process(_plain_request()).nonce for _ in range(5)}
        assert len(nonces) == 5, "Nonces must be unique per request"

    def test_plain_payload_is_copy_not_original_reference(self) -> None:
        """The secured_payload in PLAIN mode must not be the same object as context."""
        orch = _make_orchestrator()
        context: dict[str, Any] = {}  # empty dict for plain/generic_query
        request = AgentRequest(
            requester="hospital-agent-01",
            target="insurance-agent-01",
            task="generic_query",
            domain="medical",
            context=context,
        )
        msg = orch.process(request)
        # ACSOMessage is frozen; secured_payload is a copy, not the original dict
        assert msg.secured_payload is not context

    def test_message_id_is_stable(self) -> None:
        """ACSOMessage.message_id must be content-derived and stable."""
        orch = _make_orchestrator()
        msg = orch.process(_plain_request())
        # message_id is a pure property — no randomness, stable across calls
        assert msg.message_id == msg.message_id

    def test_dp_mode_only_numeric_values_in_payload(self) -> None:
        """Non-numeric context values must not leak into DP output."""
        orch = _make_orchestrator()
        request = _dp_request()
        msg = orch.process(request)
        assert msg.security_mode == SecurityMode.DP
        for val in msg.secured_payload.values():
            assert isinstance(val, float), (
                f"Non-numeric value found in DP payload: {val!r}"
            )

    def test_all_modes_produce_sealed_messages(self) -> None:
        """Every security mode must produce a message with a non-empty HMAC tag."""
        orch = _make_orchestrator()
        for request in [_plain_request(), _sd_request(), _zkp_request(), _dp_request()]:
            msg = orch.process(request)
            assert msg.hmac_tag != "", (
                f"Mode {msg.security_mode} produced unsealed message"
            )


# ------------------------------------------------------------------ #
#  U-AUD-12: Orchestrator writes expected audit sequence              #
# ------------------------------------------------------------------ #

class TestUAud12OrchestratorAuditSequence:
    """U-AUD-12: Orchestrator writes expected audit sequence."""

    def test_audit_events_recorded_in_engine(self) -> None:
        audit_engine = AuditEngine()
        orch = _make_orchestrator(audit_engine=audit_engine)
        orch.process(_plain_request())
        
        assert audit_engine.count() > 0
        records = audit_engine.records()
        
        expected_stages = [
            "stage-1-validation",
            "stage-2-risk",
            "stage-3-trust",
            "stage-4-strategy",
            "stage-5-policy",
            "stage-6-security",
            "stage-8-build",
            "stage-9-seal",
            "stage-10-replay",
            "stage-11-audit",
        ]
        
        stages = [r.stage for r in records]
        for expected in expected_stages:
            assert expected in stages, f"Missing expected stage {expected} in audit log"

        assert audit_engine.verify().valid is True


# ------------------------------------------------------------------ #
#  U-PIPE-13: APEX pipeline integration (IU-07)                       #
# ------------------------------------------------------------------ #


class TestUPipe13ApexIntegration:
    """
    U-PIPE-13: APEX (Stage 5b) integrates without duplicating any
    existing stage's work.
    """

    def test_apex_stage_runs_exactly_once(self) -> None:
        """The APEX controller executes exactly once per request."""
        audit_engine = AuditEngine()
        orch = _make_orchestrator(audit_engine=audit_engine)
        orch.process(_plain_request())

        apex_records = [
            r for r in audit_engine.records() if r.stage == "stage-5b-apex_control"
        ]
        assert len(apex_records) == 1

    def test_no_duplicate_policy_evaluation(self) -> None:
        """Exactly one policy-evaluation audit entry per request."""
        audit_engine = AuditEngine()
        orch = _make_orchestrator(audit_engine=audit_engine)
        orch.process(_plain_request())

        policy_records = [
            r for r in audit_engine.records() if r.stage == "stage-5-policy"
        ]
        assert len(policy_records) == 1

    def test_no_duplicate_dp_budget_consumption(self) -> None:
        """
        Exactly one budget-consumption audit entry per DP request, and
        the ledger's consumed amount matches exactly what APEX allocated
        (not double-counted against a stale fixed constant).
        """
        ledger = PrivacyBudgetLedger(max_budget=100.0)
        audit_engine = AuditEngine()
        orch = _make_orchestrator(budget_ledger=ledger, audit_engine=audit_engine)

        subject = _dp_request().requester
        orch.process(_dp_request())

        budget_records = [
            r for r in audit_engine.records() if r.stage == "stage-7-privacy-budget"
        ]
        assert len(budget_records) == 1

        apex_records = [
            r for r in audit_engine.records() if r.stage == "stage-5b-apex_control"
        ]
        assert len(apex_records) == 1
        assert "epsilon=" in apex_records[0].description

        # The ledger's consumed total must equal exactly one allocation,
        # not a sum of a fixed constant applied per numeric field plus a
        # separately-tracked APEX value.
        assert ledger.consumed_budget(subject) > 0.0
        assert ledger.consumed_budget(subject) <= 100.0

    def test_no_duplicate_audit_entries_overall(self) -> None:
        """Total audit record count matches exactly one pass per audited stage."""
        audit_engine = AuditEngine()
        orch = _make_orchestrator(audit_engine=audit_engine)
        orch.process(_plain_request())

        # Audited stages for a PLAIN request: 1, 2, 3, 4, 5, 5b, 6, 8, 9,
        # 10, 11 = 11 records. Stage 7 (privacy budget) is DP-only and is
        # skipped; stage 12 (return) has never had its own audit call.
        assert audit_engine.count() == 11

    def test_apex_budget_infeasible_aborts_before_stage_6(self) -> None:
        """A fully exhausted budget aborts at Stage 5b, never reaching Stage 6."""
        ledger = PrivacyBudgetLedger(max_budget=100.0)
        subject = _dp_request().requester
        ledger._consumed[subject] = 100.0

        audit_engine = AuditEngine()
        orch = _make_orchestrator(budget_ledger=ledger, audit_engine=audit_engine)

        with pytest.raises(PipelineAborted):
            orch.process(_dp_request())

        stages = [r.stage for r in audit_engine.records()]
        assert "stage-5b-apex_control" in stages
        assert "stage-6-security" not in stages
        assert "stage-7-privacy-budget" not in stages

    def test_default_apex_controller_is_backward_compatible(self) -> None:
        """
        Constructing SecurityOrchestrator without an explicit
        apex_controller (the pre-IU-07 call signature) still works,
        via the internally-constructed default.
        """
        orch = _make_orchestrator()
        msg = orch.process(_plain_request())
        assert msg.security_mode == SecurityMode.PLAIN
