import json
import urllib.request
import urllib.error

from abc import ABC, abstractmethod
from typing import Dict


class LLMAdapter(ABC):

    @abstractmethod
    def analyze(self, prompt: str) -> Dict[str, str]:
        pass


class MockLLMAdapter(LLMAdapter):
    """
    Development adapter used for testing the
    LLM pipeline without calling an external model.

    This is NOT the final LLM implementation.
    """

    def analyze(self, prompt: str) -> Dict[str, str]:
        return {
            "summary": "Security alert analysis generated from the supplied evidence.",
            "evidence": "Analysis is based only on the evidence supplied to the model.",
            "attack_chain": "The supplied graph evidence should be reviewed for correlated activity.",
            "risk_assessment": "Risk assessment should consider rule, ML and graph evidence together.",
            "investigation_steps": "Review the source IP, affected host, user activity, process activity and related alerts.",
            "confidence": "Based on supplied evidence."
        }


class OllamaLLMAdapter(LLMAdapter):
    """
    LLM adapter for local Ollama models.
    """

    def __init__(
            self,
            model: str = "qwen2.5:1.5b",
            base_url: str = "http://localhost:11434"
    ):
        self.model = model
        self.base_url = base_url.rstrip("/")

    def analyze(self, prompt: str) -> Dict[str, str]:

        payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": False
        }

        data = json.dumps(payload).encode("utf-8")

        request = urllib.request.Request(
            f"{self.base_url}/api/generate",
            data=data,
            headers={
                "Content-Type": "application/json"
            },
            method="POST"
        )

        try:
            with urllib.request.urlopen(
                    request,
                    timeout=120
            ) as response:

                response_data = json.loads(
                    response.read().decode("utf-8")
                )

            generated_text = response_data.get(
                "response",
                ""
            ).strip()

            return {
                "response": generated_text
            }

        except urllib.error.URLError as error:

            raise RuntimeError(
                f"Unable to connect to Ollama: {error}"
            ) from error