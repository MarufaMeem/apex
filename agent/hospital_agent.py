"""
ACSO-A2A  |  Hospital Agent
Holds sensitive patient data.  All outbound data is routed through
the ACSO engine — raw records NEVER leave this agent directly.
"""

from agent.base_agent           import BaseAgent
from orchestration.acso_engine  import ACSOrchestrationEngine
from protocol.message_format    import ACSOMessage
from protocol.mcp_a2a_layer     import MCPA2AChannel


class HospitalAgent(BaseAgent):
    """
    Represents a hospital data custodian.

    Private patient records are stored internally.
    The ACSO engine is the only path out.
    """

    def __init__(self, channel: MCPA2AChannel, acso_engine: ACSOrchestrationEngine):
        super().__init__("HospitalAgent", channel)
        self._acso = acso_engine

        # ── Private patient record (NEVER sent directly) ──────────── #
        self._patient_records = {
            "patient-001": {
                "age":              45,
                "disease":          "cancer",
                "insurance_active": True,
                "identity":         "SENSITIVE-ID-8821",
                "policy_number":    "POL-2024-XA91",
                "treatment_active": True,
                "ssn":              "XXX-XX-XXXX",      # always suppressed
                "name":             "John Doe",         # always suppressed
            }
        }

        print(f"[AGENT:HospitalAgent] Patient records loaded (private vault)")

    # ---------------------------------------------------------------- #
    #  Outbound: respond to eligibility query                           #
    # ---------------------------------------------------------------- #

    def respond_to_eligibility_query(
        self,
        patient_id: str,
        requester: str,
        task: str = "eligibility_check",
        zkp_statements: list[str] | None = None,
    ) -> None:
        """
        Called when an external agent requests eligibility information.
        Data is processed by ACSO before leaving the agent boundary.
        """
        print(f"\n[AGENT:HospitalAgent] Eligibility query received")
        print(f"  Patient : {patient_id}")
        print(f"  From    : {requester}")

        record = self._patient_records.get(patient_id)
        if not record:
            print(f"[AGENT:HospitalAgent] ERROR: Patient '{patient_id}' not found")
            return

        # Build the outbound request
        request = self.build_request(
            target=requester,
            task=task,
            context={"trusted": True, "patient_id": patient_id},
            sensitivity_hint="high",        # this is medical data
        )

        # ACSO engine decides the protection mode and applies it
        secured_message = self._acso.process(
            request=request,
            raw_data=record,
            zkp_statements=zkp_statements or ["eligible_for_claim", "insurance_active"],
        )

        # Send the secured envelope
        self.send(secured_message)

    # ---------------------------------------------------------------- #
    #  Handle inbound messages (query requests)                         #
    # ---------------------------------------------------------------- #

    def handle_message(self, message: ACSOMessage) -> None:
        """
        Handle incoming query from another agent.
        In this prototype the Hospital acts as both initiator and responder.
        """
        print(f"[AGENT:HospitalAgent] Handling inbound: task='{message.task}'")

        if message.task == "eligibility_query":
            patient_id = message.payload.get("patient_id", "patient-001")
            self.respond_to_eligibility_query(
                patient_id=patient_id,
                requester=message.sender,
            )
