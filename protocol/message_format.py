"""
ACSO-A2A Message Format
Defines the canonical envelope for all inter-agent messages.
"""

import hashlib
import json
from datetime import datetime, timezone
from dataclasses import dataclass, field, asdict
from typing import Any, Optional


@dataclass
class ACSOMessage:
    sender: str
    receiver: str
    task: str
    payload: Any
    security_mode: str          # ZKP | SELECTIVE_DISCLOSURE | DIFFERENTIAL_PRIVACY | PLAIN
    proof: Optional[dict] = None
    metadata: dict = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    message_id: str = ""

    def __post_init__(self):
        if not self.message_id:
            raw = f"{self.sender}{self.receiver}{self.task}{self.timestamp}"
            self.message_id = hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        return {
            "message_id": self.message_id,
            "sender": self.sender,
            "receiver": self.receiver,
            "task": self.task,
            "payload": self.payload,
            "security_mode": self.security_mode,
            "proof": self.proof,
            "metadata": self.metadata,
            "timestamp": self.timestamp,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)

    @classmethod
    def from_dict(cls, data: dict) -> "ACSOMessage":
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


@dataclass
class AgentRequest:
    """Outbound request from an agent before ACSO processing."""
    requester: str
    target: str
    task: str
    context: dict = field(default_factory=dict)
    sensitivity_hint: Optional[str] = None   # hint for policy engine
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict:
        return asdict(self)
