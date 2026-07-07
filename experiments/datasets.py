"""
ACSO v2 — Synthetic Dataset Generation for Benchmarking.
"""

from __future__ import annotations

import random
from typing import Any, Iterator

from acso.message.format import AgentRequest

_DOMAINS = ["medical", "financial", "legal", "generic"]
_TASKS = [
    "eligibility_check",
    "claim_verification",
    "treatment_authorisation",
    "fraud_investigation",
    "risk_assessment",
    "generic_query",
]
_REQUESTERS = [
    "hospital-agent-01",
    "insurance-agent-01",
    "financial-agent-01",
    "legal-agent-01",
    "demo-agent-01",
]


def generate_synthetic_request(
    r_id: int, domain: str | None = None, seed: int | None = None
) -> AgentRequest:
    """Generate a single deterministic synthetic request."""
    if seed is not None:
        random.seed(seed + r_id)

    dom = domain if domain else random.choice(_DOMAINS)
    task = random.choice(_TASKS)
    requester = random.choice(_REQUESTERS)
    target = f"agent-target-{random.randint(1, 10)}"

    # Generate some context attributes
    context: dict[str, Any] = {}
    if random.choice([True, False]):
        context["age"] = random.randint(18, 90)
    if random.choice([True, False]):
        context["insurance_active"] = random.choice([True, False])
    if random.choice([True, False]):
        context["treatment_active"] = random.choice([True, False])
    if dom == "medical" and random.choice([True, False]):
        # Keep disease out of successful requests, but add occasionally
        # to test policy violations
        if random.random() < 0.1:
            context["disease"] = "respiratory"
        else:
            context["disease_category"] = "respiratory"

    return AgentRequest(
        requester=requester,
        target=target,
        task=task,
        domain=dom,
        context=context,
    )


def generate_dataset(
    size: int, domain: str | None = None, seed: int = 42
) -> Iterator[AgentRequest]:
    """Generator yielding deterministic synthetic requests to save memory."""
    for i in range(size):
        yield generate_synthetic_request(i, domain=domain, seed=seed)
