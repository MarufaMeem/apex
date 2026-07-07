"""
ACSO-A2A  |  ACSO Orchestration Engine  (Core)

This is the central decision-making component.  Every inter-agent
message passes through here.  The engine:
  1. Classifies the task
  2. Computes a risk score
  3. Evaluates organisational policies
  4. Selects a cryptographic strategy
  5. Applies the strategy to produce a secured payload
  6. Wraps the result in an ACSOMessage envelope
"""

import time
from typing import Any, Optional

from orchestration.risk_analyzer   import analyze_risk, RiskReport
from orchestration.strategy_selector import (
    select_strategy, strategy_rationale, SecurityStrategy
)
from orchestration.policy_engine   import PolicyEngine, PolicyDecision
from crypto.zkp                    import ZKPProver, ZKPVerifier
from crypto.selective_disclosure   import (
    SelectiveDisclosureEngine, VerifiableCredential
)
from crypto.dp                     import DifferentialPrivacySanitizer
from protocol.message_format       import ACSOMessage, AgentRequest


# ------------------------------------------------------------------ #
#  ACSO Engine                                                         #
# ------------------------------------------------------------------ #

class ACSOrchestrationEngine:
    """
    Central security orchestration engine.

    Usage
    -----
    engine = ACSOrchestrationEngine()
    message = engine.process(request, raw_data)
    """

    BANNER = "=" * 60

    def __init__(self, policy_engine: Optional[PolicyEngine] = None):
        self._policy_engine = policy_engine or PolicyEngine()
        self._decision_log: list[dict] = []

    # ---------------------------------------------------------------- #
    #  Main Entry Point                                                  #
    # ---------------------------------------------------------------- #

    def process(
        self,
        request: AgentRequest,
        raw_data: dict,
        zkp_statements: Optional[list[str]] = None,
    ) -> ACSOMessage:
        """
        Process an agent-to-agent request and return a secured ACSOMessage.

        Parameters
        ----------
        request       : outbound AgentRequest from the sending agent
        raw_data      : the full private data the sender COULD share
        zkp_statements: list of predicate names to prove (ZKP mode)
        """
        print(f"\n{self.BANNER}")
        print(f" ACSO ENGINE — processing request")
        print(f" {request.requester} → {request.target}")
        print(f" Task: {request.task}")
        print(self.BANNER)

        # ── Step 1: Classify task ─────────────────────────────────── #
        from orchestration.risk_analyzer import classify_task
        domain = classify_task(request.task)
        print(f"\n[ACSO] Task classified as {domain.upper()}")

        # ── Step 2: Risk analysis ─────────────────────────────────── #
        risk_report = analyze_risk(
            task=request.task,
            data_attributes=list(raw_data.keys()),
            requester_trusted=request.context.get("trusted", True),
            sensitivity_hint=request.sensitivity_hint,
        )
        print(f"\n[ACSO] Risk score    = {risk_report.final_score}")
        print(f"[ACSO] Risk level    = {risk_report.level}")
        for factor in risk_report.factors:
            print(f"  └─ {factor}")

        # ── Step 3: Policy evaluation ─────────────────────────────── #
        print(f"\n[ACSO] Evaluating policies for domain='{domain}'")
        policy_decision = self._policy_engine.evaluate(
            domain=domain,
            risk_score=risk_report.final_score,
            requested_attributes=list(raw_data.keys()),
            context=request.context,
        )

        if not policy_decision.allowed:
            print(f"\n[ACSO] REQUEST BLOCKED by policy: {policy_decision.reason}")
            return self._build_blocked_message(request, policy_decision)

        # Remove policy-forbidden attributes before any processing
        working_data = {
            k: v for k, v in raw_data.items()
            if k not in policy_decision.enforced_redactions
        }

        # ── Step 4: Strategy selection ────────────────────────────── #
        strategy = select_strategy(risk_report)
        rationale = strategy_rationale(strategy, risk_report)
        print(f"\n[ACSO] Strategy = {strategy}")
        print(f"[ACSO] Rationale: {rationale}")

        # ── Step 5: Apply strategy ────────────────────────────────── #
        payload, proof = self._apply_strategy(
            strategy=strategy,
            data=working_data,
            task=request.task,
            requester=request.requester,
            zkp_statements=zkp_statements or [],
        )

        # ── Step 6: Build message ─────────────────────────────────── #
        message = ACSOMessage(
            sender=request.requester,
            receiver=request.target,
            task=request.task,
            payload=payload,
            security_mode=strategy,
            proof=proof,
            metadata={
                "domain":          domain,
                "risk_level":      risk_report.level,
                "risk_score":      risk_report.final_score,
                "policies_applied": policy_decision.matched_policies,
                "rationale":       rationale,
                "raw_data_sent":   False,
            },
        )

        self._log_decision(request, risk_report, strategy, policy_decision)

        print(f"\n[ACSO] Message envelope built  (id={message.message_id})")
        print(f"[ACSO] Raw data included in message: NO")
        print(f"[ACSO] Security mode: {strategy}")
        print(self.BANNER + "\n")

        return message

    # ---------------------------------------------------------------- #
    #  Strategy Application                                             #
    # ---------------------------------------------------------------- #

    def _apply_strategy(
        self,
        strategy: str,
        data: dict,
        task: str,
        requester: str,
        zkp_statements: list[str],
    ) -> tuple[Any, Optional[dict]]:

        if strategy == SecurityStrategy.ZKP:
            return self._apply_zkp(data, zkp_statements)

        elif strategy == SecurityStrategy.SELECTIVE_DISCLOSURE:
            return self._apply_selective_disclosure(data, task, requester)

        elif strategy == SecurityStrategy.DIFFERENTIAL_PRIVACY:
            return self._apply_dp(data)

        else:  # PLAIN
            print("[ACSO] PLAIN mode — returning sanitised data")
            safe = {k: v for k, v in data.items() if k not in
                    {"ssn", "identity", "name", "address"}}
            return safe, None

    # ── ZKP ──────────────────────────────────────────────────────── #

    def _apply_zkp(self, data: dict, statements: list[str]) -> tuple[dict, dict]:
        if not statements:
            statements = ["eligible_for_claim", "insurance_active"]

        print(f"\n[ACSO] Applying ZKP for statements: {statements}")
        prover = ZKPProver(private_data=data)
        proofs = {}
        for stmt in statements:
            try:
                proofs[stmt] = prover.prove(stmt)
            except ValueError as e:
                print(f"  [ZKP] Skipping unknown statement '{stmt}': {e}")

        # Payload = proof summaries only, NO raw data
        payload = {
            "type":         "ZKP_PROOF_SET",
            "statements":   list(proofs.keys()),
            "results":      {s: p["result"] for s, p in proofs.items()},
            "raw_data":     None,
        }
        return payload, proofs

    # ── Selective Disclosure ──────────────────────────────────────── #

    def _apply_selective_disclosure(
        self, data: dict, task: str, requester: str
    ) -> tuple[dict, dict]:
        print(f"\n[ACSO] Applying Selective Disclosure for task='{task}'")
        vc = VerifiableCredential(
            issuer="HospitalAgent",
            subject_id="patient-001",
            attributes=data,
        )
        engine = SelectiveDisclosureEngine(vc)
        presentation = engine.disclose(task=task, requester=requester)

        payload = {
            "type":      "SELECTIVE_DISCLOSURE_PRESENTATION",
            "disclosed": presentation["disclosed"],
            "raw_data":  None,
        }
        proof = {
            "vc_id":           presentation["vc_id"],
            "attribute_proofs": presentation["attribute_proofs"],
            "redacted_keys":   presentation["redacted_keys"],
        }
        return payload, proof

    # ── Differential Privacy ──────────────────────────────────────── #

    def _apply_dp(self, data: dict) -> tuple[dict, dict]:
        print(f"\n[ACSO] Applying Differential Privacy")
        sanitizer = DifferentialPrivacySanitizer(global_epsilon=1.0)
        sanitized = sanitizer.sanitize(data)
        budget = sanitizer.compute_privacy_budget(len(data))

        payload = {
            "type":       "DP_SANITIZED",
            "data":       sanitized,
            "raw_data":   None,
        }
        proof = {
            "type":           "DP_BUDGET",
            "privacy_budget": budget,
        }
        return payload, proof

    # ---------------------------------------------------------------- #
    #  Blocked Message                                                   #
    # ---------------------------------------------------------------- #

    def _build_blocked_message(
        self, request: AgentRequest, decision: PolicyDecision
    ) -> ACSOMessage:
        return ACSOMessage(
            sender=request.requester,
            receiver=request.target,
            task=request.task,
            payload={"type": "BLOCKED", "reason": decision.reason},
            security_mode="BLOCKED",
            proof=None,
            metadata={"policies": decision.matched_policies},
        )

    # ---------------------------------------------------------------- #
    #  Internal Logging                                                  #
    # ---------------------------------------------------------------- #

    def _log_decision(
        self,
        request: AgentRequest,
        risk: RiskReport,
        strategy: str,
        policy: PolicyDecision,
    ) -> None:
        self._decision_log.append({
            "requester": request.requester,
            "target":    request.target,
            "task":      request.task,
            "domain":    risk.domain,
            "risk_level": risk.level,
            "risk_score": risk.final_score,
            "strategy":   strategy,
            "policies":   policy.matched_policies,
            "ts":         time.time(),
        })

    def get_decision_log(self) -> list[dict]:
        return list(self._decision_log)
