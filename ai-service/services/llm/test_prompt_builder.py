from evidence_schema import (
    AlertEvidence,
    RuleEvidence,
    ModelEvidence,
    GraphEvidence
)

from prompt_builder import SecurityPromptBuilder


evidence = AlertEvidence(

    alert_id="101",

    alert_type="BRUTE_FORCE",

    severity="HIGH",

    risk_score=85.0,

    source_ip="192.168.1.20",

    destination_ip="192.168.1.10",

    user="admin",

    host="server-01",

    process="sshd",

    rule_evidence=[

        RuleEvidence(

            rule_name="BruteForceDetector",

            triggered=True,

            severity="HIGH",

            risk_score=85.0,

            details=(
                "Multiple failed authentication "
                "attempts detected."
            )
        )

    ],

    model_evidence=[

        ModelEvidence(

            model_name="XGBoost",

            prediction="ATTACK",

            confidence=0.97
        ),

        ModelEvidence(

            model_name="IsolationForest",

            prediction="ANOMALY",

            anomaly_score=-0.31
        ),

        ModelEvidence(

            model_name="Autoencoder",

            prediction="ANOMALY",

            reconstruction_error=0.42
        )

    ],

    graph_evidence=GraphEvidence(

        attack_chain_detected=True,

        node_count=6,

        edge_count=12,

        attack_nodes=[
            "user:admin",
            "ip:192.168.1.20",
            "host:server-01",
            "process:sshd",
            "alert:101"
        ],

        attack_edges=[
            "USER_TO_IP",
            "IP_TO_HOST",
            "HOST_TO_PROCESS",
            "IP_TO_ALERT",
            "USER_TO_ALERT",
            "PROCESS_TO_ALERT"
        ]
    )
)


prompt = SecurityPromptBuilder.build(
    evidence
)


print()
print("======================================")
print(" SENTINEL Security Prompt Test")
print("======================================")
print()

print(prompt)

print()

print("======================================")
print(" Prompt generation: SUCCESS")
print("======================================")