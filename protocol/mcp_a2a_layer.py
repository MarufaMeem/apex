"""
ACSO-A2A Simulated Protocol Transport Layer
Mimics an MCP/A2A-style message bus.  In production this would be
replaced by a real gRPC / HTTP / MCP transport.
"""

import json
from collections import defaultdict
from typing import Callable, List, Optional
from protocol.message_format import ACSOMessage


class MCPA2AChannel:
    """
    In-memory pub/sub bus that simulates an MCP/A2A transport channel.
    Agents register handlers; the ACSO layer routes signed envelopes.
    """

    def __init__(self, name: str = "acso-channel"):
        self.name = name
        self._subscribers: dict[str, List[Callable]] = defaultdict(list)
        self._message_log: List[dict] = []

    # ------------------------------------------------------------------ #
    #  Registration                                                        #
    # ------------------------------------------------------------------ #

    def register(self, agent_id: str, handler: Callable[[ACSOMessage], None]) -> None:
        self._subscribers[agent_id].append(handler)
        print(f"[MCP-CHANNEL] Agent '{agent_id}' registered on channel '{self.name}'")

    # ------------------------------------------------------------------ #
    #  Sending                                                             #
    # ------------------------------------------------------------------ #

    def send(self, message: ACSOMessage) -> bool:
        """Deliver an ACSOMessage to the target agent's registered handlers."""
        self._message_log.append(message.to_dict())

        handlers = self._subscribers.get(message.receiver, [])
        if not handlers:
            print(f"[MCP-CHANNEL] WARNING: No handler registered for '{message.receiver}'")
            return False

        print(f"[MCP-CHANNEL] Routing message {message.message_id[:8]}... "
              f"{message.sender} → {message.receiver} | mode={message.security_mode}")

        for handler in handlers:
            handler(message)

        return True

    # ------------------------------------------------------------------ #
    #  Diagnostics                                                         #
    # ------------------------------------------------------------------ #

    def get_log(self) -> List[dict]:
        return list(self._message_log)

    def print_log(self) -> None:
        print(f"\n{'='*60}")
        print(f" CHANNEL LOG: {self.name}  ({len(self._message_log)} messages)")
        print(f"{'='*60}")
        for i, msg in enumerate(self._message_log, 1):
            print(f"\n[{i}] {msg['sender']} → {msg['receiver']} | {msg['security_mode']}")
            print(f"    task      : {msg['task']}")
            print(f"    msg_id    : {msg.get('message_id','?')}")
            print(f"    timestamp : {msg['timestamp']}")
        print(f"{'='*60}\n")


# Singleton default channel used by the demo
default_channel = MCPA2AChannel(name="acso-default")
