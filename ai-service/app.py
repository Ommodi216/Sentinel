from datetime import datetime
from typing import Any, Dict

from fastapi import FastAPI, Body
from fastapi.middleware.cors import CORSMiddleware

from services.feature_extractor import FeatureExtractor
from services.xgboost_service import XGBoostService
from services.lightgbm_service import LightGBMService
from services.isolation_forest_service import IsolationForestService
from services.autoencoder_service import AutoencoderService
from services.gnn_service import GNNService

from services.llm.evidence_schema import (
    AlertEvidence,
    ModelEvidence,
    GraphEvidence,
    RuleEvidence
)

from services.llm.analysis_service import (
    SecurityAnalysisService
)

from services.llm.llm_adapter import (
    OllamaLLMAdapter
)


app = FastAPI(
    title="SENTINEL AI Service",
    description="AI/ML microservice for the SENTINEL SIEM platform",
    version="1.0.0"
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:8080",
        "http://127.0.0.1:8080"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# =========================================================
# LLM Security Analyst
# =========================================================

llm_adapter = OllamaLLMAdapter(
    model="qwen2.5:1.5b",
    base_url="http://localhost:11434"
)

security_analysis_service = (
    SecurityAnalysisService(
        llm_adapter
    )
)


@app.get("/")
def root():
    return {
        "service": "SENTINEL AI Service",
        "status": "running",
        "version": "1.0.0"
    }


@app.get("/health")
def health():
    return {
        "status": "UP",
        "service": "sentinel-ai-service",
        "timestamp": datetime.utcnow().isoformat()
    }


@app.post("/analyze")
def analyze(
        log: Dict[str, Any] = Body(...)
):

    # =====================================================
    # STEP 1 — Feature Extraction
    # =====================================================

    features = FeatureExtractor.extract(
        log
    )

    vector = FeatureExtractor.to_vector(
        features
    )


    # =====================================================
    # STEP 2 — XGBoost
    # =====================================================

    xgboost_result = (
        XGBoostService.predict(
            vector
        )
    )


    # =====================================================
    # STEP 3 — LightGBM
    # =====================================================

    lightgbm_result = (
        LightGBMService.predict(
            vector
        )
    )


    # =====================================================
    # STEP 4 — Isolation Forest
    # =====================================================

    isolation_forest_result = (
        IsolationForestService.predict(
            vector
        )
    )


    # =====================================================
    # STEP 5 — Autoencoder
    # =====================================================

    autoencoder_result = (
        AutoencoderService.predict(
            vector
        )
    )


    # =====================================================
    # STEP 6 — GNN Event
    # =====================================================

    gnn_event = {

        "user": features.user,

        "source_ip": features.source_ip,

        "host": features.host,

        "process": features.process,

        "alert_id": log.get(
            "alert_id"
        ),

        "alert_type": (
                log.get("alert_type")
                or log.get("event_type")
                or "SECURITY_ALERT"
        )
    }


    # =====================================================
    # STEP 7 — GNN Correlation
    # =====================================================

    gnn_result = (
        GNNService.predict(
            [gnn_event]
        )
    )


    # =====================================================
    # STEP 8 — Rule Evidence
    # =====================================================

    rule_evidence = []

    event_type = (
            log.get(
                "event_type"
            )
            or "UNKNOWN"
    )

    severity = (
            log.get(
                "severity"
            )
            or "UNKNOWN"
    )

    risk_score = float(
        features.risk_score
    )


    if features.suspicious == 1:

        rule_evidence.append(
            RuleEvidence(
                rule_name="SUSPICIOUS_ACTIVITY",
                triggered=True,
                severity=severity,
                risk_score=risk_score,
                details=(
                    "The supplied event "
                    "was classified as suspicious."
                )
            )
        )


    if features.unauthorized == 1:

        rule_evidence.append(
            RuleEvidence(
                rule_name="UNAUTHORIZED_ACCESS",
                triggered=True,
                severity=severity,
                risk_score=risk_score,
                details=(
                    "The supplied event "
                    "was classified as unauthorized."
                )
            )
        )


    if event_type.upper() == "BRUTE_FORCE":

        rule_evidence.append(
            RuleEvidence(
                rule_name="BRUTE_FORCE",
                triggered=True,
                severity=severity,
                risk_score=risk_score,
                details=(
                    "The supplied event "
                    "has event type BRUTE_FORCE."
                )
            )
        )


    # =====================================================
    # STEP 9 — ML Model Evidence
    # =====================================================

    model_evidence = []


    model_evidence.append(
        ModelEvidence(
            model_name="XGBoost",
            prediction=xgboost_result["label"],
            confidence=xgboost_result[
                "attack_probability"
            ],
            details=(
                "Attack probability returned "
                "by XGBoost."
            )
        )
    )


    model_evidence.append(
        ModelEvidence(
            model_name="LightGBM",
            prediction=lightgbm_result["label"],
            confidence=lightgbm_result[
                "attack_probability"
            ],
            details=(
                "Attack probability returned "
                "by LightGBM."
            )
        )
    )


    model_evidence.append(
        ModelEvidence(
            model_name="Isolation Forest",
            prediction=isolation_forest_result[
                "label"
            ],
            anomaly_score=isolation_forest_result[
                "anomaly_score"
            ],
            details=(
                "Anomaly score returned "
                "by Isolation Forest."
            )
        )
    )


    model_evidence.append(
        ModelEvidence(
            model_name="Autoencoder",
            prediction=autoencoder_result[
                "label"
            ],
            reconstruction_error=(
                autoencoder_result[
                    "reconstruction_error"
                ]
            ),
            details=(
                "Reconstruction error returned "
                "by the Autoencoder."
            )
        )
    )


    # =====================================================
    # STEP 10 — GNN Evidence
    # =====================================================

    graph_evidence = GraphEvidence(

        attack_chain_detected=(
            gnn_result[
                "attack_chain_detected"
            ]
        ),

        node_count=(
            gnn_result[
                "node_count"
            ]
        ),

        edge_count=(
            gnn_result[
                "edge_count"
            ]
        ),

        attack_nodes=(
            gnn_result[
                "attack_nodes"
            ]
        ),

        attack_edges=(
            gnn_result.get(
                "attack_edges",
                []
            )
        )
    )


    # =====================================================
    # STEP 11 — Complete Evidence Package
    # =====================================================

    evidence = AlertEvidence(

        alert_id=(
            str(log["alert_id"])
            if log.get("alert_id") is not None
            else None
        ),

        alert_type=(
                log.get(
                    "alert_type"
                )
                or log.get(
            "event_type"
        )
                or "SECURITY_ALERT"
        ),

        severity=severity,

        risk_score=risk_score,

        source_ip=features.source_ip,

        destination_ip=features.destination_ip,

        user=features.user,

        host=features.host,

        process=features.process,

        rule_evidence=rule_evidence,

        model_evidence=model_evidence,

        graph_evidence=graph_evidence
    )


    # =====================================================
    # STEP 12 — LLM Security Analyst
    # =====================================================

    llm_result = (
        security_analysis_service.analyze(
            evidence
        )
    )


    # =====================================================
    # STEP 13 — Final AI Response
    # =====================================================

    return {

        "status": "ANALYZED",

        "service": "sentinel-ai-service",

        "timestamp": (
            datetime.utcnow().isoformat()
        ),

        "features": (
            features.model_dump()
        ),

        "feature_vector": vector,

        "xgboost": xgboost_result,

        "lightgbm": lightgbm_result,

        "isolation_forest": (
            isolation_forest_result
        ),

        "autoencoder": (
            autoencoder_result
        ),

        "gnn": gnn_result,

        "llm_security_analysis": (
            llm_result
        )
    }