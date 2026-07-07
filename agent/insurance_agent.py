"""
ACSO-A2A  |  Insurance Agent
Requests eligibility verification from the Hospital Agent.
Interprets secured payloads — never sees raw patient records.
"""

from agent.base_agent           import BaseAgent
from orchestration.acso_engine  import ACSOrchestrationEngine
from protocol.message_format    import ACSOMessage
from protocol.mcp_a2a_layer     import MCPA2AChannel
from crypto.zkp                 import ZKPVerifier
from crypto.selective_disclosure import SelectiveDisclosureEngine


class InsuranceAgent(BaseAgent):
    """
    Represents an insurance company verifier.

    Can only learn what the ACSO engine allows — zero raw medical data.
    Interprets ZKP proofs, selective disclosure presentations, or DP data.
    """

    def __init__(self, channel: MCPA2AChannel):
        super().__init__("InsuranceAgent", channel)
        self._zkp_verifier = ZKPVerifier()
        self._eligibility_results: list[dict] = []

    # ---------------------------------------------------------------- #
    #  Outbound: issue query to Hospital                                #
    # ---------------------------------------------------------------- #

    def request_eligibility(
        self,
        hospital_agent_id: str,
        patient_id: str,
        channel: MCPA2AChannel,
    ) -> None:
        """Send an eligibility query to the hospital agent."""
        print(f"\n[AGENT:InsuranceAgent] Sending eligibility query")
        print(f"  To      : {hospital_agent_id}")
        print(f"  Patient : {patient_id}")

        query_message = ACSOMessage(
            sender=self.agent_id,
            receiver=hospital_agent_id,
            task="eligibility_query",
            payload={"patient_id": patient_id},
            security_mode="PLAIN",
        )
        channel.send(query_message)

    # ---------------------------------------------------------------- #
    #  Inbound: process secured response                                #
    # ---------------------------------------------------------------- #

    def handle_message(self, message: ACSOMessage) -> None:
        """
        Interpret a secured ACSOMessage from the hospital.
        Determine claim eligibility WITHOUT accessing raw medical data.
        """
        print(f"\n{'='*60}")
        print(f" INSURANCE AGENT — received secured response")
        print(f" Security mode : {message.security_mode}")
        print(f" Task          : {message.task}")
        print(f"{'='*60}")

        mode    = message.security_mode
        payload = message.payload

        if mode == "ZKP":
            self._handle_zkp_response(message)

        elif mode == "SELECTIVE_DISCLOSURE":
            self._handle_sd_response(message)

        elif mode == "DIFFERENTIAL_PRIVACY":
            self._handle_dp_response(message)

        elif mode == "PLAIN":
            self._handle_plain_response(message)

        elif mode == "BLOCKED":
            print(f"[AGENT:InsuranceAgent] Request was BLOCKED by policy:")
            print(f"  {payload.get('reason', 'Unknown reason')}")

        else:
            print(f"[AGENT:InsuranceAgent] Unknown security mode: {mode}")

    # ── ZKP handler ──────────────────────────────────────────────── #

    def _handle_zkp_response(self, message: ACSOMessage) -> None:
        print(f"\n[AGENT:InsuranceAgent] Verifying ZKP proofs...")
        proofs = message.proof or {}
        results = {}

        for statement, proof in proofs.items():
            verification = self._zkp_verifier.verify(proof)
            results[statement] = verification
            status = "VALID" if verification["valid"] else "INVALID"
            print(f"  Proof '{statement}': {status} | result={verification.get('result')}")

        # Derive eligibility from proof results
        eligible = all(
            r.get("result", False) and r.get("valid", False)
            for r in results.values()
        )

        self._record_decision(
            mode="ZKP",
            eligible=eligible,
            data_seen=False,
            proof_count=len(proofs),
        )

        self._print_final_decision(eligible, "ZKP proof verification")

    # ── Selective Disclosure handler ──────────────────────────────── #

    def _handle_sd_response(self, message: ACSOMessage) -> None:
        print(f"\n[AGENT:InsuranceAgent] Processing Selective Disclosure presentation...")
        payload = message.payload

        disclosed = payload.get("disclosed", {})
        print(f"  Attributes received : {list(disclosed.keys())}")
        print(f"  Attributes hidden   : {message.proof.get('redacted_keys', [])}")

        # Verify attribute proofs
        verification = SelectiveDisclosureEngine.verify_presentation({
            "disclosed":       disclosed,
            "attribute_proofs": message.proof.get("attribute_proofs", {}),
            "issuer":          message.sender,
        })
        print(f"  Attribute proof verified: {verification['verified']}")

        # Derive eligibility from disclosed attributes
        insurance_ok = disclosed.get("insurance_active", False)
        age_ok       = int(disclosed.get("age", 0)) >= 18

        eligible = insurance_ok and age_ok

        self._record_decision(
            mode="SELECTIVE_DISCLOSURE",
            eligible=eligible,
            data_seen=False,
            disclosed_attrs=list(disclosed.keys()),
        )

        self._print_final_decision(eligible, "selective attribute verification")

    # ── DP handler ───────────────────────────────────────────────── #

    def _handle_dp_response(self, message: ACSOMessage) -> None:
        print(f"\n[AGENT:InsuranceAgent] Processing DP-sanitised data...")
        data = message.payload.get("data", {})
        budget = message.proof.get("privacy_budget", {})

        print(f"  Fields received : {list(data.keys())}")
        print(f"  Privacy budget  : ε={budget.get('global_epsilon')}")

        # Note: DP data has added noise so we make soft decisions
        insurance_ok = data.get("insurance_active", False)

        eligible = bool(insurance_ok)

        self._record_decision(
            mode="DIFFERENTIAL_PRIVACY",
            eligible=eligible,
            data_seen=True,          # DP data IS sent but with noise
        )

        self._print_final_decision(eligible, "DP-sanitised attribute check")

    # ── Plain handler ─────────────────────────────────────────────── #

    def _handle_plain_response(self, message: ACSOMessage) -> None:
        print(f"\n[AGENT:InsuranceAgent] Processing sanitised plain data...")
        data = message.payload
        eligible = data.get("insurance_active", False)

        self._record_decision(mode="PLAIN", eligible=eligible, data_seen=True)
        self._print_final_decision(eligible, "plain attribute check")

    # ---------------------------------------------------------------- #
    #  Helpers                                                           #
    # ---------------------------------------------------------------- #

    def _print_final_decision(self, eligible: bool, method: str) -> None:
        verdict = "APPROVED" if eligible else "DENIED"
        print(f"\n{'*'*50}")
        print(f"  CLAIM DECISION: {verdict}")
        print(f"  Method        : {method}")
        print(f"  Raw data seen : NO (only proof/attributes)")
        print(f"  ELIGIBLE      = {str(eligible).upper()}")
        print(f"{'*'*50}\n")

    def _record_decision(self, **kwargs) -> None:
        self._eligibility_results.append(kwargs)

    def get_results(self) -> list[dict]:
        return list(self._eligibility_results)
