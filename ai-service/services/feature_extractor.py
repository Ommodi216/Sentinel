from typing import Any, Dict

from schemas.features import LogFeatures


class FeatureExtractor:
    """
    Converts raw SIEM log data into standardized AI features
    and numerical ML feature vectors.
    """

    @staticmethod
    def extract(log: Dict[str, Any]) -> LogFeatures:

        return LogFeatures(
            timestamp=log.get("timestamp", 0.0),
            source_ip=log.get("source_ip", "0.0.0.0"),
            destination_ip=log.get("destination_ip"),
            source_port=log.get("source_port"),
            destination_port=log.get("destination_port"),
            protocol=log.get("protocol"),
            failed_attempts=log.get("failed_attempts", 0),
            successful_attempts=log.get("successful_attempts", 0),
            request_count=log.get("request_count", 0),
            response_size=log.get("response_size", 0),
            suspicious=log.get("suspicious", 0),
            unauthorized=log.get("unauthorized", 0),
            risk_score=log.get("risk_score", 0.0),
            user=log.get("user"),
            host=log.get("host"),
            process=log.get("process")
        )

    @staticmethod
    def to_vector(features: LogFeatures) -> list[float]:
        """
        Converts standardized features into a numerical
        vector suitable for ML models.
        """

        protocol_mapping = {
            "TCP": 1.0,
            "UDP": 2.0,
            "ICMP": 3.0
        }

        protocol_value = protocol_mapping.get(
            (features.protocol or "").upper(),
            0.0
        )

        vector = [
            features.failed_attempts,
            features.successful_attempts,
            features.request_count,
            features.response_size,
            features.source_port or 0,
            features.destination_port or 0,
            protocol_value,
            features.suspicious,
            features.unauthorized,
            features.risk_score
        ]

        return [float(value) for value in vector]