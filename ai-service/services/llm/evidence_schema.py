from typing import List, Optional

from pydantic import BaseModel, Field


class ModelEvidence(BaseModel):
    """
    Evidence produced by an individual AI/ML model.
    """

    model_name: str

    prediction: str

    confidence: Optional[float] = None

    anomaly_score: Optional[float] = None

    reconstruction_error: Optional[float] = None

    details: Optional[str] = None


class RuleEvidence(BaseModel):
    """
    Evidence produced by deterministic SIEM rules.
    """

    rule_name: str

    triggered: bool

    severity: Optional[str] = None

    risk_score: Optional[float] = None

    details: Optional[str] = None


class GraphEvidence(BaseModel):
    """
    Evidence produced by GNN correlation.
    """

    attack_chain_detected: bool

    node_count: int = Field(
        default=0,
        ge=0
    )

    edge_count: int = Field(
        default=0,
        ge=0
    )

    attack_nodes: List[str] = Field(
        default_factory=list
    )

    attack_edges: List[str] = Field(
        default_factory=list
    )


class AlertEvidence(BaseModel):
    """
    Complete evidence package supplied to
    the LLM Security Analyst.
    """

    alert_id: Optional[str] = None

    alert_type: str

    severity: str

    risk_score: float

    source_ip: Optional[str] = None

    destination_ip: Optional[str] = None

    user: Optional[str] = None

    host: Optional[str] = None

    process: Optional[str] = None

    rule_evidence: List[RuleEvidence] = Field(
        default_factory=list
    )

    model_evidence: List[ModelEvidence] = Field(
        default_factory=list
    )

    graph_evidence: Optional[GraphEvidence] = None