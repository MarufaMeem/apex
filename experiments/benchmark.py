"""
ACSO v2 — Benchmark Harness.
"""

from __future__ import annotations

import ctypes
import os
import sys
import time
from datetime import datetime, timezone
import concurrent.futures
from pathlib import Path
from typing import Any, Sequence

from acso.audit.engine import AuditEngine
from acso.audit.verifier import AuditVerifier
from acso.crypto.selective_disclosure.engine import SelectiveDisclosureEngine, SimpleDomainPolicy
from acso.crypto.zkp.protocol import ZKPProtocol
from acso.crypto.zkp.verifier import ZKPVerifier
from acso.message.format import AgentRequest, SecurityMode
from acso.orchestration.pipeline import SecurityOrchestrator
from acso.orchestration.policy_engine import PolicyEngine, PolicyDecision
from acso.orchestration.policy_loader import PolicyLoader
from acso.orchestration.risk_analyzer import RiskAnalyzer, RiskLevel
from acso.orchestration.strategy_selector import StrategySelector, StrategyDecision
from acso.orchestration.trust_engine import TrustEngine
from acso.privacy.ledger import PrivacyBudgetLedger
from acso.privacy.mechanisms import DifferentialPrivacyMechanism
from acso.privacy.randomness import CryptographicRandomnessSource, SeededRandomnessSource
from acso.transport.integrity import MessageIntegrityLayer
from acso.transport.nonce import NonceManager

_CONFIG_DIR = Path(__file__).parent.parent / "configs"
_SHARED_SECRET = b"super-secret-integration-key-32b!"


def get_memory_usage() -> int:
    """Return resident memory usage in bytes (cross-platform, stdlib-only)."""
    if sys.platform == "win32":
        try:
            class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_ulong),
                    ("PageFaultCount", ctypes.c_ulong),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]
            pid = os.getpid()
            process_handle = ctypes.windll.kernel32.OpenProcess(0x0400 | 0x0010, False, pid)
            counters = PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(counters)
            ctypes.windll.psapi.GetProcessMemoryInfo(
                process_handle,
                ctypes.byref(counters),
                ctypes.sizeof(counters)
            )
            ctypes.windll.kernel32.CloseHandle(process_handle)
            return counters.WorkingSetSize
        except Exception:
            return 0
    else:
        try:
            import resource
            return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
        except Exception:
            return 0


class BenchmarkRunner:
    """Harness to execute latencies, throughput, and scalability benchmarks."""

    def __init__(self, seed: int = 42) -> None:
        self.seed = seed
        self.loader = PolicyLoader(_CONFIG_DIR)
        self.loader.load_all()
        self.rng = SeededRandomnessSource(seed, _research_mode_override=True)
        self.audit_engine = AuditEngine()
        self.nonce_manager = NonceManager()
        self.privacy_ledger = PrivacyBudgetLedger()
        self.orchestrator = SecurityOrchestrator(
            policy_loader=self.loader,
            risk_analyzer=RiskAnalyzer(self.loader),
            trust_engine=TrustEngine(self.loader),
            strategy_selector=StrategySelector(self.loader),
            policy_engine=PolicyEngine(self.loader),
            sd_engine=SelectiveDisclosureEngine(SimpleDomainPolicy()),
            zkp_protocol=ZKPProtocol(session_id="benchmark-session", randomness=self.rng),
            dp_mechanism=DifferentialPrivacyMechanism(randomness=self.rng),
            dp_budget_ledger=self.privacy_ledger,
            integrity_layer=MessageIntegrityLayer(),
            nonce_manager=self.nonce_manager,
            audit_engine=self.audit_engine,
            shared_secret=_SHARED_SECRET,
        )

    def measure_component_latencies(self, iterations: int = 50) -> dict[str, list[float]]:
        """Measure isolated execution time for all 14 metrics targets."""
        latencies: dict[str, list[float]] = {k: [] for k in [
            "e2e_orchestration",
            "risk_analysis",
            "trust_evaluation",
            "strategy_selection",
            "policy_evaluation",
            "selective_disclosure",
            "zkp_prove",
            "zkp_verify",
            "differential_privacy",
            "hmac_seal",
            "hmac_verify",
            "nonce_verification",
            "audit_append",
            "audit_verification"
        ]}

        # Sample request context to trigger different modules
        request = AgentRequest(
            requester="hospital-agent-01",
            target="insurance-agent-01",
            task="claim_verification",
            domain="medical",
            context={"insurance_active": True, "age": 45},
        )
        
        # Risk & Trust Setup
        ra = RiskAnalyzer(self.loader)
        te = TrustEngine(self.loader)
        ss = StrategySelector(self.loader)
        pe = PolicyEngine(self.loader)
        
        risk_assessment = ra.analyze(request)
        trust_assessment = te.evaluate(request.requester)
        strategy = ss.select_strategy(risk_assessment, trust_assessment, request.domain)

        # 1. Orchestration (E2E)
        for _ in range(iterations):
            # Reset Nonce cache to avoid replay block
            self.nonce_manager._used_nonces.clear()
            start = time.perf_counter()
            self.orchestrator.process(request)
            latencies["e2e_orchestration"].append(time.perf_counter() - start)

        # 2. Risk analysis
        for _ in range(iterations):
            start = time.perf_counter()
            ra.analyze(request)
            latencies["risk_analysis"].append(time.perf_counter() - start)

        # 3. Trust evaluation
        for _ in range(iterations):
            start = time.perf_counter()
            te.evaluate(request.requester)
            latencies["trust_evaluation"].append(time.perf_counter() - start)

        # 4. Strategy selection
        for _ in range(iterations):
            start = time.perf_counter()
            ss.select_strategy(risk_assessment, trust_assessment, request.domain)
            latencies["strategy_selection"].append(time.perf_counter() - start)

        # 5. Policy evaluation
        for _ in range(iterations):
            start = time.perf_counter()
            pe.evaluate(request.domain, strategy, request)
            latencies["policy_evaluation"].append(time.perf_counter() - start)

        # 6. Selective Disclosure
        sd_policy = SimpleDomainPolicy(
            forbidden_attributes=frozenset(),
            disclosure_schema={request.task: ["age", "insurance_active"]},
        )
        sd_engine = SelectiveDisclosureEngine(sd_policy)
        for _ in range(iterations):
            start = time.perf_counter()
            sd_engine.disclose(request.context, request.task, request.requester, request.target, request.requester)
            latencies["selective_disclosure"].append(time.perf_counter() - start)

        # 7 & 8. ZKP Proving and Verification
        zkp_protocol = ZKPProtocol(session_id="session-lat", randomness=self.rng)
        zkp_verifier = ZKPVerifier(zkp_protocol.get_verification_key())
        proof = zkp_protocol.prove("insurance_active", {"insurance_active": True}, "a" * 32)
        
        for _ in range(iterations):
            start = time.perf_counter()
            zkp_protocol.prove("insurance_active", {"insurance_active": True}, "a" * 32)
            latencies["zkp_prove"].append(time.perf_counter() - start)

        for _ in range(iterations):
            zkp_verifier._used_proof_nonces.clear()
            start = time.perf_counter()
            zkp_verifier.verify(proof)
            latencies["zkp_verify"].append(time.perf_counter() - start)

        # 9. Differential Privacy
        dp = DifferentialPrivacyMechanism(randomness=self.rng)
        for _ in range(iterations):
            start = time.perf_counter()
            dp.laplace(40.0, 1.0, 1.0)
            latencies["differential_privacy"].append(time.perf_counter() - start)

        # 10 & 11. HMAC Sealing and Verification
        msg = self.orchestrator.process(request)
        integrity = MessageIntegrityLayer()
        
        for _ in range(iterations):
            start = time.perf_counter()
            integrity.seal(msg, _SHARED_SECRET)
            latencies["hmac_seal"].append(time.perf_counter() - start)

        for _ in range(iterations):
            start = time.perf_counter()
            integrity.verify(msg, _SHARED_SECRET)
            latencies["hmac_verify"].append(time.perf_counter() - start)

        # 12. Nonce verification
        for _ in range(iterations):
            # Reset Nonces
            self.nonce_manager._used_nonces.clear()
            nonce = self.nonce_manager.generate()
            now = datetime.now(timezone.utc)
            start = time.perf_counter()
            self.nonce_manager.consume(nonce, now)
            latencies["nonce_verification"].append(time.perf_counter() - start)

        # 13 & 14. Audit Append and Verification
        audit = AuditEngine()
        for i in range(iterations):
            start = time.perf_counter()
            audit.append(
                transaction_id=f"tx-{i}",
                timestamp="2026-07-01T12:00:00Z",
                stage="test",
                actor="hospital-agent-01",
                event_type="test-event",
                description="test",
                security_mode="PLAIN",
            )
            latencies["audit_append"].append(time.perf_counter() - start)

        records = list(audit.records())
        for _ in range(iterations):
            start = time.perf_counter()
            AuditVerifier.verify(records)
            latencies["audit_verification"].append(time.perf_counter() - start)

        return latencies

    def run_throughput(self, requests_count: int, threads: int) -> tuple[float, float]:
        """Measure total time and throughput for threading scaling."""
        requests = [
            AgentRequest(
                requester="hospital-agent-01",
                target="insurance-agent-01",
                task="generic_query",
                domain="medical",
                context={},
            )
            for _ in range(requests_count)
        ]

        def process_request(req: AgentRequest) -> None:
            # Clear nonce cache to prevent replay failures
            self.nonce_manager._used_nonces.clear()
            self.orchestrator.process(req)

        cpu_start = time.process_time()
        start = time.perf_counter()

        if threads == 1:
            for req in requests:
                process_request(req)
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
                executor.map(process_request, requests)

        total_time = time.perf_counter() - start
        cpu_time = time.process_time() - cpu_start

        return total_time, cpu_time
