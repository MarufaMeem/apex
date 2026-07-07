"""
ACSO-A2A  |  Base Agent
Abstract base class for all agents in the ACSO framework.
"""

from abc import ABC, abstractmethod
from typing import Optional, Callable

from protocol.message_format import ACSOMessage, AgentRequest
from protocol.mcp_a2a_layer  import MCPA2AChannel


class BaseAgent(ABC):
    """
    Abstract base class.  Concrete agents inherit from this.

    Responsibilities
    ----------------
    - Register on a transport channel
    - Send requests through the ACSO engine
    - Handle incoming ACSOMessages
    """

    def __init__(self, agent_id: str, channel: MCPA2AChannel):
        self.agent_id   = agent_id
        self._channel   = channel
        self._inbox: list[ACSOMessage] = []
        self._channel.register(agent_id, self._on_receive)
        print(f"[AGENT] '{agent_id}' initialised")

    # ---------------------------------------------------------------- #
    #  Sending                                                           #
    # ---------------------------------------------------------------- #

    def send(self, message: ACSOMessage) -> bool:
        return self._channel.send(message)

    # ---------------------------------------------------------------- #
    #  Receiving                                                         #
    # ---------------------------------------------------------------- #

    def _on_receive(self, message: ACSOMessage) -> None:
        print(f"\n[AGENT:{self.agent_id}] Received message from '{message.sender}'")
        print(f"  mode     : {message.security_mode}")
        print(f"  task     : {message.task}")
        self._inbox.append(message)
        self.handle_message(message)

    @abstractmethod
    def handle_message(self, message: ACSOMessage) -> None:
        """Process an incoming secured message."""

    # ---------------------------------------------------------------- #
    #  Request Building                                                  #
    # ---------------------------------------------------------------- #

    def build_request(
        self,
        target: str,
        task: str,
        context: Optional[dict] = None,
        sensitivity_hint: Optional[str] = None,
    ) -> AgentRequest:
        return AgentRequest(
            requester=self.agent_id,
            target=target,
            task=task,
            context=context or {},
            sensitivity_hint=sensitivity_hint,
        )

    # ---------------------------------------------------------------- #
    #  Inbox Access                                                      #
    # ---------------------------------------------------------------- #

    def get_inbox(self) -> list[ACSOMessage]:
        return list(self._inbox)

    def last_message(self) -> Optional[ACSOMessage]:
        return self._inbox[-1] if self._inbox else None
