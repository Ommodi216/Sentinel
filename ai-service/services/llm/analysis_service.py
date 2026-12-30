from typing import Dict, Any

from services.llm.evidence_schema import AlertEvidence
from services.llm.prompt_builder import SecurityPromptBuilder
from services.llm.llm_adapter import LLMAdapter

class SecurityAnalysisService:
    """
    Orchestrates the complete SENTINEL
    LLM security-analysis workflow.
    """

    def __init__(
            self,
            llm_adapter: LLMAdapter
    ):

        self.llm_adapter = (
            llm_adapter
        )

    def analyze(
            self,
            evidence: AlertEvidence
    ) -> Dict[str, Any]:

        # -----------------------------------------
        # Build grounded security prompt
        # -----------------------------------------

        prompt = (
            SecurityPromptBuilder.build(
                evidence
            )
        )

        # -----------------------------------------
        # Send prompt to configured LLM adapter
        # -----------------------------------------

        analysis = (
            self.llm_adapter.analyze(
                prompt
            )
        )

        # -----------------------------------------
        # Return complete analysis package
        # -----------------------------------------

        return {

            "alert_id": evidence.alert_id,

            "alert_type": evidence.alert_type,

            "severity": evidence.severity,

            "risk_score": evidence.risk_score,

            "analysis": analysis

        }