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


class LightGBMService:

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
            "lightgbm",
            "lightgbm_model.joblib"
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

        probability = model.predict_proba(
            input_data
        )[0][1]

        return {
            "model": "LightGBM",
            "prediction": int(prediction),
            "label": (
                "ATTACK"
                if int(prediction) == 1
                else "NORMAL"
            ),
            "attack_probability": round(
                float(probability),
                6
            )
        }