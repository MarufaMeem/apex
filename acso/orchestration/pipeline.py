"""
ACSO v2 — SecurityOrchestrator Pipeline (Phase 3, Milestone 7).

The SecurityOrchestrator is the single entry point for inter-agent security
processing.  It coordinates thirteen explicitly ordered stages — validation,
risk, trust, strategy, policy, APEX adaptive privacy control, cryptographic
application, privacy budget, message construction, integrity sealing, replay
protection, audit completion, and delivery — without reimplementing any
subsystem logic.

Design invariants
-----------------
* Dependency-injected only: all subsystems are passed at construction time.
* Stateless per instance: no mutable fields on SecurityOrchestrator itself.
* All per-request mutable state is isolated inside OrchestratorContext.
* Exceptions propagate naturally; no boolean coercions.
* Security decisions originate only from Policy/Risk/Trust/Strategy subsystems.
* Cryptographic operations originate only from their dedicated subsystems.
* The pipeline is suitable for a research prototype targeting IEEE TDSC/TIFS,
  ACM CCS, NDSS, or USENIX Security.
"""

from __future__ import annotations

import logging
import secrets
import uuid
from datetime import datetime, timezone
from typing import Any

from acso.audit.engine import AuditEngine
from acso.core.exceptions import AgentNotRegistered, PipelineAborted
from acso.crypto.selective_disclosure.engine import (
    SelectiveDisclosureEngine,
    SimpleDomainPolicy,
)
from acso.crypto.zkp.protocol import ZKPProtocol
from acso.crypto.zkp.statement_map import ZKPTaskStatementMapper
from acso.message.format import ACSOMessage, AgentRequest, ProtocolVersion, SecurityMode
from acso.orchestration.apex_layer import APEXController
from acso.orchestration.context import OrchestratorContext
from acso.orchestration.policy_engine import PolicyEngine
from acso.orchestration.policy_loader import PolicyLoader
from acso.orchestration.risk_analyzer import RiskAnalyzer
from acso.orchestration.strategy_selector import StrategySelector
from acso.orchestration.trust_engine import TrustEngine
from acso.privacy.adaptive_allocation import RiskAwareBudgetAllocator, TrustAwareDecisionEngine
from acso.privacy.exposure_state import ExposureLedgerManager
from acso.privacy.ledger import PrivacyBudgetLedger
from acso.privacy.mechanisms import DifferentialPrivacyMechanism
from acso.transport.integrity import MessageIntegrityLayer
from acso.transport.nonce import NonceManager

_log = logging.getLogger(__name__)

# DP parameters used when the mechanism is applied.
# Calibrated for the medical research prototype (Laplace mechanism).
_DP_SENSITIVITY: float = 1.0
_DP_EPSILON: float = 1.0


class SecurityOrchestrator:
    """
    Thirteen-stage security orchestration pipeline for ACSO v2.

    All subsystem instances are injected at construction time and are
    shared across requests.  The orchestrator itself carries no per-request
    mutable state — all transient data lives inside :class:`OrchestratorContext`.

    Parameters
    ----------
    policy_loader : PolicyLoader
        Source for all YAML configuration (agents, risk weights, policies,
        strategy matrix, trust tiers, defaults, …).
    risk_analyzer : RiskAnalyzer
        Computes objective risk assessment from request attributes and domain.
    trust_engine : TrustEngine
        Returns per-agent runtime trust scores and tiers.
    strategy_selector : StrategySelector
        Maps (risk, trust, policy) to a SecurityMode without agent input.
    policy_engine : PolicyEngine
        Enforces domain policy; authoritative source of ``security_mode``.
    sd_engine : SelectiveDisclosureEngine
        Applies three-layer attribute filtering and commitment scheme.
    zkp_protocol : ZKPProtocol
        Generates Fiat-Shamir proofs from task-mapped statement lists.
    dp_mechanism : DifferentialPrivacyMechanism
        Applies calibrated Laplace / Gaussian noise to numeric values.
    dp_budget_ledger : PrivacyBudgetLedger
        Sequential composition tracker; raises BudgetExhausted when full.
    integrity_layer : MessageIntegrityLayer
        Seals and verifies ACSOMessage via HMAC-SHA-256.
    nonce_manager : NonceManager
        Generates and consumes per-message nonces; enforces replay protection.
    audit_engine : AuditEngine
        Appends hash-chained records for every pipeline stage.
    shared_secret : bytes
        HMAC key shared between this orchestrator instance and its verifiers.
        Must be at least 32 bytes of cryptographically random material.
    apex_controller : APEXController | None
        APEX adaptive privacy-control layer (Research Implementation
        Blueprint, Algorithm 1). Optional for backward compatibility:
        when omitted, a default controller is constructed internally
        from ``policy_loader``, ``dp_budget_ledger``, and
        ``audit_engine`` (all already required above), so existing
        callers that predate APEX continue to work unmodified.
    """

    def __init__(
        self,
        policy_loader: PolicyLoader,
        risk_analyzer: RiskAnalyzer,
        trust_engine: TrustEngine,
        strategy_selector: StrategySelector,
        policy_engine: PolicyEngine,
        sd_engine: SelectiveDisclosureEngine,
        zkp_protocol: ZKPProtocol,
        dp_mechanism: DifferentialPrivacyMechanism,
        dp_budget_ledger: PrivacyBudgetLedger,
        integrity_layer: MessageIntegrityLayer,
        nonce_manager: NonceManager,
        audit_engine: AuditEngine,
        shared_secret: bytes,
        apex_controller: APEXController | None = None,
    ) -> None:
        if not shared_secret:
            raise ValueError("shared_secret must not be empty")

        # All fields are immutable after construction.
        self._policy_loader = policy_loader
        self._risk_analyzer = risk_analyzer
        self._trust_engine = trust_engine
        self._strategy_selector = strategy_selector
        self._policy_engine = policy_engine
        self._sd_engine = sd_engine
        self._zkp_protocol = zkp_protocol
        self._dp_mechanism = dp_mechanism
        self._dp_budget_ledger = dp_budget_ledger
        self._integrity_layer = integrity_layer
        self._nonce_manager = nonce_manager
        self._audit_engine = audit_engine
        self._shared_secret = shared_secret

        if apex_controller is None:
            trust_decision_engine = TrustAwareDecisionEngine(policy_loader)
            budget_allocator = RiskAwareBudgetAllocator(
                dp_budget_ledger, policy_loader, audit_engine, trust_decision_engine
            )
            apex_controller = APEXController(
                ExposureLedgerManager(), budget_allocator, audit_engine
            )
        self._apex_controller = apex_controller

    # ------------------------------------------------------------------ #
    #  Public API                                                          #
    # ------------------------------------------------------------------ #

    def process(self, request: AgentRequest) -> ACSOMessage:
        """
        Process a single inter-agent security request through all thirteen stages.

        Parameters
        ----------
        request : AgentRequest
            The incoming request from a sending agent.

        Returns
        -------
        ACSOMessage
            A sealed, HMAC-authenticated, replay-protected wire message.

        Raises
        ------
        PipelineAborted
            If policy evaluation denies the request or the mode is BLOCKED.
        AgentNotRegistered
            If the requester is not known to the trust engine.
        BudgetExhausted
            If the DP privacy budget for the target subject is exhausted.
        ReplayDetected
            If the generated nonce has already been consumed (extremely rare;
            indicates a CSPRNG collision or replay attack).
        MessageExpired
            If the timestamp falls outside the permitted clock-skew window.
        IntegrityCheckFailed
            If the HMAC sealing step encounters an internal inconsistency.
        ConfigurationError
            If any YAML configuration lookup fails (unknown task, domain, etc.).
        """
        # ------------------------------------------------------------ #
        # Stage 1 — Validate request, determine policy, create context  #
        # ------------------------------------------------------------ #
        transaction_id = _new_transaction_id()
        _log.info(
            "Pipeline started: transaction_id=%s requester=%r target=%r task=%r",
            transaction_id,
            request.requester,
            request.target,
            request.task,
        )

        # Verify requester is registered (raises AgentNotRegistered if not)
        self._verify_requester(request.requester)

        # Determine the applicable security policy from request domain
        policy_name = self._resolve_policy_name(request)

        ctx = OrchestratorContext(
            request=request,
            policy_name=policy_name,
        )
        self._audit(ctx, transaction_id, 
            "stage-1-validation",
            f"Request accepted: transaction_id={transaction_id} "
            f"requester={request.requester!r} target={request.target!r} "
            f"task={request.task!r} policy={policy_name!r}",
        )

        # ------------------------------------------------------------ #
        # Stage 2 — Risk Analysis                                       #
        # ------------------------------------------------------------ #
        risk = self._risk_analyzer.analyze(request)
        ctx.set_risk(risk)
        self._audit(ctx, transaction_id, 
            "stage-2-risk",
            f"Risk assessed: score={risk.risk_score} level={risk.risk_level.value} "
            f"matched={sorted(risk.matched_attributes)}",
        )
        _log.debug("Stage 2 complete: risk_level=%s", risk.risk_level)

        # ------------------------------------------------------------ #
        # Stage 3 — Trust Evaluation                                    #
        # ------------------------------------------------------------ #
        trust = self._trust_engine.evaluate(request.requester)
        ctx.set_trust(trust)
        self._audit(ctx, transaction_id, 
            "stage-3-trust",
            f"Trust evaluated: agent={trust.agent_id!r} "
            f"score={trust.trust_score} tier={trust.trust_tier!r}",
        )
        _log.debug("Stage 3 complete: trust_tier=%s", trust.trust_tier)

        # ------------------------------------------------------------ #
        # Stage 4 — Strategy Selection                                  #
        # ------------------------------------------------------------ #
        strategy = self._strategy_selector.select_strategy(risk, trust, policy_name)
        ctx.set_strategy(strategy)
        self._audit(ctx, transaction_id, 
            "stage-4-strategy",
            f"Strategy selected: mode={strategy.security_mode.value} "
            f"reason={strategy.reason!r}",
        )
        _log.debug("Stage 4 complete: security_mode=%s", strategy.security_mode)

        # ------------------------------------------------------------ #
        # Stage 5 — Policy Evaluation                                   #
        # ------------------------------------------------------------ #
        decision = self._policy_engine.evaluate(policy_name, strategy, request)
        ctx.set_policy(decision)
        self._audit(ctx, transaction_id, 
            "stage-5-policy",
            f"Policy evaluated: allowed={decision.allowed} "
            f"mode={decision.security_mode.value} reason={decision.reason!r}",
        )

        if not decision.allowed:
            _log.warning(
                "Pipeline aborted at stage 5: transaction_id=%s reason=%r",
                transaction_id,
                decision.reason,
            )
            raise PipelineAborted(decision.reason, transaction_id)

        _log.debug("Stage 5 complete: policy allowed")

        # ------------------------------------------------------------ #
        # Stage 5b — APEX Adaptive Privacy Control                      #
        # ------------------------------------------------------------ #
        # Inserted after policy evaluation (not before, per the Blueprint's
        # own stated precedence: policy > state > budget) so that APEX's
        # Exposure Ledger side effect never fires for a request policy has
        # already vetoed. fact_id is request-level (one decide() call per
        # request, not per attribute) — see IU-07 report for why.
        apex_decision = self._apex_controller.decide(
            candidate_mode=decision.security_mode,
            risk_assessment=risk,
            trust_assessment=trust,
            subject_id=request.requester,
            domain=request.domain,
            fact_id=f"task:{request.task}",
            transaction_id=transaction_id,
        )
        self._audit(ctx, transaction_id,
            "stage-5b-apex_control",
            f"APEX decision: mode={apex_decision.mode.value} "
            f"epsilon={apex_decision.epsilon} rationale={apex_decision.rationale!r}",
        )

        if apex_decision.mode == SecurityMode.BLOCKED:
            _log.warning(
                "Pipeline aborted at stage 5b: transaction_id=%s reason=%r",
                transaction_id,
                apex_decision.rationale,
            )
            raise PipelineAborted(apex_decision.rationale, transaction_id)

        _log.debug("Stage 5b complete: mode=%s", apex_decision.mode)

        # ------------------------------------------------------------ #
        # Stage 6 — Apply Security (branch on security_mode only)       #
        # ------------------------------------------------------------ #
        secured_payload: dict[str, Any] = {}
        proof_dict: dict[str, Any] = {}
        privacy_cost: float | None = None
        mode = apex_decision.mode

        if mode == SecurityMode.PLAIN:
            # Copy payload unchanged — no cryptographic transformation
            secured_payload = dict(request.context)
            ctx.set_security_result(
                security_mode=mode,
                protected_payload=secured_payload,
            )
            self._audit(ctx, transaction_id, 
                "stage-6-security",
                "Security applied: mode=PLAIN payload copied unchanged",
            )

        elif mode == SecurityMode.SD:
            # Build a SimpleDomainPolicy from the policy decision so the SD
            # engine applies consistent attribute filtering.
            # required_disclosure contains the task-schema permitted keys.
            sd_policy = SimpleDomainPolicy(
                forbidden_attributes=decision.forbidden_attributes,
                disclosure_schema={
                    request.task: list(decision.required_disclosure)
                } if decision.required_disclosure else {},
            )
            # Re-create a task-specific engine with the resolved policy.
            # We delegate to the existing sd_engine's mechanism by constructing
            # a fresh engine with the policy-driven domain policy.
            task_sd_engine = SelectiveDisclosureEngine(domain_policy=sd_policy)
            presentation = task_sd_engine.disclose(
                data=request.context,
                task=request.task,
                requester=request.requester,
                issuer=request.target,
                subject_id=request.requester,
            )
            secured_payload = presentation.to_dict()
            ctx.set_security_result(
                security_mode=mode,
                protected_payload=secured_payload,
                proof=presentation,
            )
            self._audit(ctx, transaction_id, 
                "stage-6-security",
                f"Security applied: mode=SD disclosed={presentation.disclosed_count} "
                f"redacted={presentation.redacted_count}",
            )

        elif mode == SecurityMode.ZKP:
            # Statements MUST come from ZKPTaskStatementMapper — never from
            # the requesting agent.
            statements = ZKPTaskStatementMapper.statements_for(request.task)
            zkp_nonce = self._nonce_manager.generate()[:32]  # ZKP needs 32-char nonce
            proofs = []
            for statement in statements:
                p = self._zkp_protocol.prove(
                    statement=statement,
                    working_data=dict(request.context),
                    nonce=zkp_nonce,
                )
                proofs.append(p.to_dict())

            proof_dict = {
                "protocol": "acso-zkp-v2",
                "task": request.task,
                "statements": statements,
                "proofs": proofs,
            }
            # Payload does not expose raw attribute values in ZKP mode.
            secured_payload = {}
            ctx.set_security_result(
                security_mode=mode,
                protected_payload=secured_payload,
                proof=proof_dict,
            )
            self._audit(ctx, transaction_id, 
                "stage-6-security",
                f"Security applied: mode=ZKP statements={statements} "
                f"proof_count={len(proofs)}",
            )

        elif mode == SecurityMode.DP:
            # Apply Laplace noise to all numeric fields; redact non-numeric.
            # Do NOT deduct privacy budget here — that happens in Stage 7.
            # epsilon is APEX's adaptive allocation for this request (Stage
            # 5b), replacing the previous fixed _DP_EPSILON constant; the
            # existing per-field accounting structure is otherwise unchanged.
            assert apex_decision.epsilon is not None  # guaranteed when mode == DP
            apex_epsilon = apex_decision.epsilon
            noisy: dict[str, Any] = {}
            epsilon_cost = 0.0
            for key, value in request.context.items():
                if isinstance(value, (int, float)):
                    noisy_val = self._dp_mechanism.laplace(
                        value=float(value),
                        sensitivity=_DP_SENSITIVITY,
                        epsilon=apex_epsilon,
                    )
                    noisy[key] = noisy_val
                    epsilon_cost += apex_epsilon
                # Non-numeric values are omitted from DP output
            privacy_cost = max(epsilon_cost, apex_epsilon)  # at least one epsilon unit
            secured_payload = noisy
            ctx.set_security_result(
                security_mode=mode,
                protected_payload=secured_payload,
                privacy_cost=privacy_cost,
            )
            self._audit(ctx, transaction_id, 
                "stage-6-security",
                f"Security applied: mode=DP noisy_fields={len(noisy)} "
                f"privacy_cost={privacy_cost:.4f} (budget not yet deducted)",
            )

        elif mode == SecurityMode.BLOCKED:
            # Should have been caught in Stage 5; guard defensively.
            raise PipelineAborted("security_mode is BLOCKED", transaction_id)

        else:
            raise PipelineAborted(
                f"Unhandled security_mode: {mode!r}", transaction_id
            )

        _log.debug("Stage 6 complete: mode=%s", mode)

        # ------------------------------------------------------------ #
        # Stage 7 — Privacy Budget (DP only)                            #
        # ------------------------------------------------------------ #
        if mode == SecurityMode.DP:
            subject_id = request.requester
            cost = ctx.privacy_cost if ctx.privacy_cost is not None else _DP_EPSILON
            # BudgetExhausted propagates naturally — no message is built
            self._dp_budget_ledger.consume(subject_id=subject_id, epsilon=cost)
            self._audit(ctx, transaction_id, 
                "stage-7-privacy-budget",
                f"Privacy budget consumed: subject={subject_id!r} "
                f"epsilon={cost:.4f}",
            )
            _log.debug("Stage 7 complete: budget consumed epsilon=%s", cost)

        # ------------------------------------------------------------ #
        # Stage 8 — Build ACSOMessage                                   #
        # ------------------------------------------------------------ #
        nonce = self._nonce_manager.generate()
        timestamp = datetime.now(timezone.utc)
        timestamp_iso = timestamp.isoformat()

        # proof field in ACSOMessage must be dict[str, Any]
        message_proof: dict[str, Any]
        if isinstance(proof_dict, dict) and proof_dict:
            message_proof = proof_dict
        elif ctx.proof is not None and isinstance(ctx.proof, dict):
            message_proof = ctx.proof
        else:
            message_proof = {}

        unsigned_message = ACSOMessage(
            transaction_id=transaction_id,
            nonce=nonce,
            timestamp_iso=timestamp_iso,
            protocol_version=ProtocolVersion.V2.value,
            requester_id=request.requester,
            target_id=request.target,
            task=request.task,
            domain=request.domain,
            security_mode=mode,
            secured_payload=secured_payload,
            proof=message_proof,
            audit_metadata={
                "policy_name": policy_name,
                "risk_score": risk.risk_score,
                "risk_level": risk.risk_level.value,
                "trust_tier": trust.trust_tier,
            },
            hmac_tag="",
        )
        self._audit(ctx, transaction_id, 
            "stage-8-build",
            f"ACSOMessage built: transaction_id={transaction_id} "
            f"nonce={nonce[:8]}... mode={mode.value}",
        )
        _log.debug("Stage 8 complete: message built")

        # ------------------------------------------------------------ #
        # Stage 9 — Seal message (HMAC)                                 #
        # ------------------------------------------------------------ #
        sealed_message = self._integrity_layer.seal(unsigned_message, self._shared_secret)
        ctx.set_message(sealed_message)
        self._audit(ctx, transaction_id, 
            "stage-9-seal",
            f"Message sealed: hmac_tag={sealed_message.hmac_tag[:16]}...",
        )
        _log.debug("Stage 9 complete: HMAC tag applied")

        # ------------------------------------------------------------ #
        # Stage 10 — Replay Protection                                  #
        # ------------------------------------------------------------ #
        # consume() raises ReplayDetected, MessageExpired, or InvalidNonceError
        self._nonce_manager.consume(nonce=nonce, timestamp=timestamp)
        self._audit(ctx, transaction_id, 
            "stage-10-replay",
            f"Replay protection: nonce={nonce[:8]}... consumed at {timestamp_iso}",
        )
        _log.debug("Stage 10 complete: nonce consumed")

        # ------------------------------------------------------------ #
        # Stage 11 — Audit                                              #
        # ------------------------------------------------------------ #
        self._audit(ctx, transaction_id, 
            "stage-11-audit",
            f"Pipeline complete: transaction_id={transaction_id} "
            f"mode={mode.value} stages=13",
        )
        ctx.complete()
        _log.info(
            "Pipeline finished: transaction_id=%s duration_ms=%.1f",
            transaction_id,
            ctx.duration_ms(),
        )

        # ------------------------------------------------------------ #
        # Stage 12 — Return sealed ACSOMessage                          #
        # ------------------------------------------------------------ #
        return sealed_message

    # ------------------------------------------------------------------ #
    #  Private helpers                                                     #
    # ------------------------------------------------------------------ #

    def _audit(
        self,
        ctx: OrchestratorContext,
        transaction_id: str,
        stage: str,
        description: str,
    ) -> None:
        request = ctx.request
        self._audit_engine.append(
            transaction_id=transaction_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            stage=stage,
            actor=request.requester,
            event_type="orchestration",
            description=description,
            security_mode=ctx.security_mode.value if ctx.security_mode else "UNKNOWN",
            risk_score=ctx.risk_assessment.risk_score if ctx.risk_assessment else None,
            trust_tier=ctx.trust_assessment.trust_tier if ctx.trust_assessment else "UNKNOWN",
            policy_name=ctx.policy_name,
        )


    def _verify_requester(self, requester: str) -> None:
        """
        Confirm the requester is registered.

        Delegates to TrustEngine; raises AgentNotRegistered if unknown.
        This is a deliberate probe — a valid evaluate() call confirms
        registration without side effects (scoring is read-only for this check).
        """
        # TrustEngine.evaluate raises AgentNotRegistered for unknown agents.
        # We call it here for the side-effect of that check only; the result
        # is not used yet (Stage 3 performs the authoritative evaluation).
        try:
            self._trust_engine.evaluate(requester)
        except AgentNotRegistered:
            _log.warning("Stage 1: requester %r is not registered", requester)
            raise

    def _resolve_policy_name(self, request: AgentRequest) -> str:
        """
        Return the security policy name that governs this request.

        Policy name is derived from the request domain.  The domain must
        match a key in ``security_policies.yaml``.
        """
        policies = self._policy_loader.security_policies().policies
        if request.domain in policies:
            return request.domain
        # Fallback: use the YAML defaults
        return self._policy_loader.defaults().default_domain


# --------------------------------------------------------------------------- #
#  Module-level helpers                                                         #
# --------------------------------------------------------------------------- #


def _new_transaction_id() -> str:
    """Generate a cryptographically unique transaction identifier."""
    return str(uuid.uuid4())
