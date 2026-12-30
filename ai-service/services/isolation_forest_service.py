import os

import joblib
import pandas as pd


FEATURE_COLUMNS = [
    "failed_attempts",
    "successful_attempts",
    "request_count",
    "response_size",
    "source_port",
    "destination_port",
    "protocol",
    "suspicious",
    "unauthorized",
    "risk_score"
]


class IsolationForestService:

    _model = None

    @classmethod
    def load_model(cls):

        if cls._model is not None:
            return cls._model

        current_directory = os.path.dirname(
            os.path.abspath(__file__)
        )

        model_path = os.path.join(
            current_directory,
            "..",
            "models",
            "isolation_forest",
            "isolation_forest_model.joblib"
        )

        model_path = os.path.abspath(model_path)

        cls._model = joblib.load(model_path)

        return cls._model

    @classmethod
    def predict(cls, feature_vector):

        if len(feature_vector) != len(FEATURE_COLUMNS):
            raise ValueError(
                f"Expected {len(FEATURE_COLUMNS)} features, "
                f"but received {len(feature_vector)}"
            )

        model = cls.load_model()

        input_data = pd.DataFrame(
            [feature_vector],
            columns=FEATURE_COLUMNS
        )

        prediction = model.predict(
            input_data
        )[0]

        anomaly_score = model.decision_function(
            input_data
        )[0]

        is_anomaly = prediction == -1

        return {
            "model": "Isolation Forest",
            "prediction": int(prediction),
            "label": (
                "ANOMALY"
                if is_anomaly
                else "NORMAL"
            ),
            "is_anomaly": bool(is_anomaly),
            "anomaly_score": round(
                float(anomaly_score),
                6
            )
        }