"""System configuration, status, and experiment endpoints."""

from fastapi import APIRouter, Depends

from app.api.deps import require_auth
from app.audit.engine import get_audit_engine
from app.core.config import get_settings
from app.models.base import APIResponse
from app.storage.repository import get_repository

router = APIRouter(prefix="/system", tags=["System"])


@router.get("/health")
async def health_check() -> dict:
    return {"status": "ok", "version": get_settings().app_version}


@router.get("/config", response_model=APIResponse)
async def get_config(_: dict = Depends(require_auth)) -> APIResponse:
    settings = get_settings()
    return APIResponse.ok({
        "app_name": settings.app_name,
        "version": settings.app_version,
        "environment": settings.environment.value,
        "zkp_protocol_version": settings.zkp_protocol_version,
        "dp_global_epsilon_ceiling": settings.dp_global_epsilon_ceiling,
        "trust_default_tier": settings.trust_default_tier,
        "storage_backend": settings.storage_backend,
        "log_level": settings.log_level,
    })


@router.get("/status", response_model=APIResponse)
async def get_status(_: dict = Depends(require_auth)) -> APIResponse:
    from app.services.verification_service import get_orchestrator, get_privacy_ledger
    repo = get_repository()
    audit = get_audit_engine()
    orch = get_orchestrator()
    ledger = get_privacy_ledger()

    trust_snap = orch._trust_engine.snapshot()
    budget_subjects = len(ledger._consumed)

    return APIResponse.ok({
        "subsystems": {
            "zkp": {
                "status": "active",
                "protocol": "fiat-shamir-v2",
                "session": "acso-platform-session",
            },
            "selective_disclosure": {
                "status": "active",
                "layers": 3,
            },
            "differential_privacy": {
                "status": "active",
                "mechanism": "laplace",
                "subjects_tracked": budget_subjects,
            },
            "trust_engine": {
                "status": "active",
                "agents": len(trust_snap.entries),
            },
            "policy_engine": {
                "status": "active",
            },
            "audit": {
                "status": "active",
                "events": audit.count(),
            },
            "storage": {
                "status": "memory",
                "entities": {
                    "credentials": repo.credentials.count(),
                    "verification_requests": repo.verification_requests.count(),
                    "policies": repo.policies.count(),
                    "trust_scores": repo.trust_scores.count(),
                },
            },
        }
    })


@router.get("/experiments", response_model=APIResponse)
async def list_experiments(_: dict = Depends(require_auth)) -> APIResponse:
    import time
    from acso.message.format import AgentRequest
    from acso.core.exceptions import PipelineAborted
    from app.services.verification_service import get_orchestrator

    orch = get_orchestrator()

    scenarios = [
        {
            "id": "EXP-01",
            "name": "Medical Eligibility Check",
            "description": "hospital-agent-01 -> insurance-agent-01 | eligibility_check | medical domain",
            "request": AgentRequest(
                "hospital-agent-01", "insurance-agent-01",
                "eligibility_check", "medical",
                {"age": 35, "insurance_active": True},
            ),
        },
        {
            "id": "EXP-02",
            "name": "Financial Claim Verification",
            "description": "insurance-agent-01 -> financial-agent-01 | claim_verification | financial domain",
            "request": AgentRequest(
                "insurance-agent-01", "financial-agent-01",
                "claim_verification", "financial",
                {"policy_number": "P-12345", "insurance_active": True},
            ),
        },
        {
            "id": "EXP-03",
            "name": "Treatment Authorisation",
            "description": "hospital-agent-01 -> insurance-agent-01 | treatment_authorisation | medical domain",
            "request": AgentRequest(
                "hospital-agent-01", "insurance-agent-01",
                "treatment_authorisation", "medical",
                {"insurance_active": True, "disease_category": "chronic"},
            ),
        },
        {
            "id": "EXP-04",
            "name": "Generic Risk Assessment",
            "description": "demo-agent-01 -> hospital-agent-01 | risk_assessment | generic domain",
            "request": AgentRequest(
                "demo-agent-01", "hospital-agent-01",
                "risk_assessment", "generic",
                {"age": 42},
            ),
        },
    ]

    results = []
    for scenario in scenarios:
        start = time.perf_counter()
        try:
            msg = orch.process(scenario["request"])
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            results.append({
                "id": scenario["id"],
                "name": scenario["name"],
                "description": scenario["description"],
                "status": "completed",
                "security_mode": msg.security_mode.value,
                "allowed": True,
                "duration_ms": duration_ms,
                "timestamp": msg.timestamp_iso,
            })
        except PipelineAborted as exc:
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            results.append({
                "id": scenario["id"],
                "name": scenario["name"],
                "description": scenario["description"],
                "status": "blocked",
                "allowed": False,
                "duration_ms": duration_ms,
                "timestamp": None,
                "error": str(exc),
            })
        except Exception as exc:
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            results.append({
                "id": scenario["id"],
                "name": scenario["name"],
                "description": scenario["description"],
                "status": "error",
                "allowed": False,
                "duration_ms": duration_ms,
                "timestamp": None,
                "error": str(exc),
            })

    return APIResponse.ok({"experiments": results})


@router.get("/benchmarks", response_model=APIResponse)
async def run_benchmarks(_: dict = Depends(require_auth)) -> APIResponse:
    """Run micro-benchmarks against real acso subsystems and return timing data."""
    import secrets as _secrets
    import time
    from acso.crypto.selective_disclosure.engine import SelectiveDisclosureEngine, SimpleDomainPolicy
    from acso.core.exceptions import PipelineAborted
    from acso.message.format import AgentRequest
    from app.services.verification_service import get_orchestrator

    orch = get_orchestrator()
    results = []

    # ZKP proof generation (N=200 proofs)
    N = 200
    t0 = time.perf_counter()
    for _ in range(N):
        nonce = _secrets.token_hex(16)
        orch._zkp_protocol.prove("insurance_active", {"insurance_active": True}, nonce)
    zkp_ms = (time.perf_counter() - t0) * 1000
    results.append({"name": "ZKP proof generation", "metric": "ms/proof",
                    "value": round(zkp_ms / N, 3), "scope": "ZKP"})

    # Selective disclosure (N=200 disclosures)
    _sd_engine = SelectiveDisclosureEngine(SimpleDomainPolicy())
    _sd_data = {"age": 35, "insurance_active": True, "name": "BenchAgent"}
    t0 = time.perf_counter()
    for _ in range(N):
        _sd_engine.disclose(data=_sd_data, task="eligibility_check",
                            requester="bench-r", issuer="bench-i", subject_id="bench-s")
    sd_ms = (time.perf_counter() - t0) * 1000
    results.append({"name": "Selective disclosure", "metric": "ms/disclosure",
                    "value": round(sd_ms / N, 3), "scope": "SD"})

    # Laplace DP noise (N=1000 applications)
    N_DP = 1000
    t0 = time.perf_counter()
    for i in range(N_DP):
        orch._dp_mechanism.laplace(float(i % 100), sensitivity=1.0, epsilon=1.0)
    dp_ms = (time.perf_counter() - t0) * 1000
    results.append({"name": "DP Laplace noise", "metric": "ms/query",
                    "value": round(dp_ms / N_DP, 3), "scope": "DP"})

    # Risk analysis (N=100 evaluations)
    N_RISK = 100
    t0 = time.perf_counter()
    for i in range(N_RISK):
        req = AgentRequest("hospital-agent-01", "insurance-agent-01",
                           "eligibility_check", "medical", {"age": 30 + i % 50})
        orch._risk_analyzer.analyze(req)
    risk_ms = (time.perf_counter() - t0) * 1000
    results.append({"name": "Risk analysis", "metric": "ms/evaluation",
                    "value": round(risk_ms / N_RISK, 3), "scope": "Policy"})

    # Full pipeline end-to-end (N=10 requests)
    N_PIPE = 10
    pipe_times = []
    for i in range(N_PIPE):
        req = AgentRequest("hospital-agent-01", "insurance-agent-01",
                           "eligibility_check", "medical",
                           {"age": 35 + i, "insurance_active": True})
        t0 = time.perf_counter()
        try:
            orch.process(req)
        except (PipelineAborted, Exception):
            pass
        pipe_times.append((time.perf_counter() - t0) * 1000)
    avg_pipe = sum(pipe_times) / len(pipe_times) if pipe_times else 0.0
    results.append({"name": "Full pipeline (12-stage)", "metric": "ms/request",
                    "value": round(avg_pipe, 3), "scope": "Pipeline"})

    # Audit chain write (N=50 events into a fresh engine to avoid polluting production log)
    from app.audit.engine import AuditEngine as _AppAuditEngine
    from app.models.audit import AuditEventType
    _bench_audit = _AppAuditEngine()
    N_AUDIT = 50
    t0 = time.perf_counter()
    for i in range(N_AUDIT):
        _bench_audit.record(AuditEventType.ZKP_PROOF_GENERATED,
                            transaction_id=f"bench-{i}", actor_id="bench",
                            subject_id="bench")
    audit_ms = (time.perf_counter() - t0) * 1000
    results.append({"name": "Audit chain write", "metric": "ms/event",
                    "value": round(audit_ms / N_AUDIT, 3), "scope": "Audit"})

    return APIResponse.ok({"benchmarks": results})
