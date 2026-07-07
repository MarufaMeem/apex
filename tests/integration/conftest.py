"""
Integration test fixtures for ACSO v2.
"""

from pathlib import Path

import pytest

from acso.audit.engine import AuditEngine
from acso.crypto.selective_disclosure.engine import SelectiveDisclosureEngine, SimpleDomainPolicy
from acso.crypto.zkp.protocol import ZKPProtocol
from acso.orchestration.pipeline import SecurityOrchestrator
from acso.orchestration.policy_engine import PolicyEngine
from acso.orchestration.policy_loader import PolicyLoader
from acso.orchestration.risk_analyzer import RiskAnalyzer
from acso.orchestration.strategy_selector import StrategySelector
from acso.orchestration.trust_engine import TrustEngine
from acso.privacy.ledger import PrivacyBudgetLedger
from acso.privacy.mechanisms import DifferentialPrivacyMechanism
from acso.privacy.randomness import CryptographicRandomnessSource
from acso.transport.integrity import MessageIntegrityLayer
from acso.transport.nonce import NonceManager

_CONFIG_DIR = Path(__file__).parent.parent.parent / "configs"
_SHARED_SECRET = b"super-secret-integration-key-32b!"


@pytest.fixture
def policy_loader() -> PolicyLoader:
    loader = PolicyLoader(_CONFIG_DIR)
    loader.load_all()
    return loader


@pytest.fixture
def audit_engine() -> AuditEngine:
    return AuditEngine()


@pytest.fixture
def privacy_ledger() -> PrivacyBudgetLedger:
    return PrivacyBudgetLedger(max_budget=10.0)


@pytest.fixture
def nonce_manager() -> NonceManager:
    return NonceManager(max_clock_skew_seconds=300)


@pytest.fixture
def orchestrator(
    policy_loader: PolicyLoader,
    audit_engine: AuditEngine,
    privacy_ledger: PrivacyBudgetLedger,
    nonce_manager: NonceManager,
) -> SecurityOrchestrator:
    rng = CryptographicRandomnessSource()
    return SecurityOrchestrator(
        policy_loader=policy_loader,
        risk_analyzer=RiskAnalyzer(policy_loader),
        trust_engine=TrustEngine(policy_loader),
        strategy_selector=StrategySelector(policy_loader),
        policy_engine=PolicyEngine(policy_loader),
        sd_engine=SelectiveDisclosureEngine(SimpleDomainPolicy()),
        zkp_protocol=ZKPProtocol(session_id="integration-session", randomness=rng),
        dp_mechanism=DifferentialPrivacyMechanism(randomness=rng),
        dp_budget_ledger=privacy_ledger,
        integrity_layer=MessageIntegrityLayer(),
        nonce_manager=nonce_manager,
        audit_engine=audit_engine,
        shared_secret=_SHARED_SECRET,
    )
