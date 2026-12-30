import json
import os

import joblib
import numpy as np
import torch
import torch.nn as nn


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


class Autoencoder(nn.Module):

    def __init__(self):
        super().__init__()

        self.encoder = nn.Sequential(
            nn.Linear(10, 8),
            nn.ReLU(),
            nn.Linear(8, 4)
        )

        self.decoder = nn.Sequential(
            nn.Linear(4, 8),
            nn.ReLU(),
            nn.Linear(8, 10)
        )

    def forward(self, x):
        encoded = self.encoder(x)
        decoded = self.decoder(encoded)
        return decoded


class AutoencoderService:

    _model = None
    _scaler = None
    _threshold = None

    @classmethod
    def load_resources(cls):

        if (
                cls._model is not None
                and cls._scaler is not None
                and cls._threshold is not None
        ):
            return

        current_directory = os.path.dirname(
            os.path.abspath(__file__)
        )

        model_directory = os.path.abspath(
            os.path.join(
                current_directory,
                "..",
                "models",
                "autoencoder"
            )
        )

        model_path = os.path.join(
            model_directory,
            "autoencoder_model.pt"
        )

        scaler_path = os.path.join(
            model_directory,
            "scaler.joblib"
        )

        metadata_path = os.path.join(
            model_directory,
            "metadata.json"
        )

        # ----------------------------------------
        # Load Autoencoder model
        # ----------------------------------------

        cls._model = Autoencoder()

        cls._model.load_state_dict(
            torch.load(
                model_path,
                map_location=torch.device("cpu")
            )
        )

        cls._model.eval()

        # ----------------------------------------
        # Load scaler
        # ----------------------------------------

        cls._scaler = joblib.load(
            scaler_path
        )

        # ----------------------------------------
        # Load metadata
        # ----------------------------------------

        with open(
                metadata_path,
                "r",
                encoding="utf-8"
        ) as file:

            metadata = json.load(file)

        # ----------------------------------------
        # Validate input size
        # ----------------------------------------

        input_size = metadata.get(
            "input_size"
        )

        if input_size != len(FEATURE_COLUMNS):

            raise ValueError(
                "Autoencoder input size mismatch: "
                f"metadata={input_size}, "
                f"features={len(FEATURE_COLUMNS)}"
            )

        # ----------------------------------------
        # Load anomaly threshold
        # ----------------------------------------

        if "anomaly_threshold" not in metadata:

            raise ValueError(
                "Autoencoder metadata does not contain "
                "'anomaly_threshold'"
            )

        cls._threshold = float(
            metadata["anomaly_threshold"]
        )

    @classmethod
    def predict(cls, feature_vector):

        # ----------------------------------------
        # Validate feature vector
        # ----------------------------------------

        if len(feature_vector) != len(FEATURE_COLUMNS):

            raise ValueError(
                f"Expected {len(FEATURE_COLUMNS)} features, "
                f"but received {len(feature_vector)}"
            )

        # ----------------------------------------
        # Load model resources
        # ----------------------------------------

        cls.load_resources()

        # ----------------------------------------
        # Convert input
        # ----------------------------------------

        input_array = np.array(
            [feature_vector],
            dtype=np.float32
        )

        # ----------------------------------------
        # Apply training scaler
        # ----------------------------------------

        scaled_input = cls._scaler.transform(
            input_array
        )

        tensor_input = torch.tensor(
            scaled_input,
            dtype=torch.float32
        )

        # ----------------------------------------
        # Reconstruction
        # ----------------------------------------

        with torch.no_grad():

            reconstructed = cls._model(
                tensor_input
            )

        # ----------------------------------------
        # Reconstruction error
        # ----------------------------------------

        reconstruction_error = torch.mean(
            (tensor_input - reconstructed) ** 2,
            dim=1
        ).item()

        # ----------------------------------------
        # Anomaly decision
        # ----------------------------------------

        is_anomaly = (
                reconstruction_error
                > cls._threshold
        )

        # ----------------------------------------
        # Return result
        # ----------------------------------------

        return {
            "model": "Autoencoder",

            "is_anomaly": bool(
                is_anomaly
            ),

            "label": (
                "ANOMALY"
                if is_anomaly
                else "NORMAL"
            ),

            "reconstruction_error": round(
                float(reconstruction_error),
                6
            ),

            "threshold": round(
                float(cls._threshold),
                6
            )
        }