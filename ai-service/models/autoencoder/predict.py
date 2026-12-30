import json
import os

import joblib
import numpy as np
import pandas as pd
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

    def __init__(self, input_size):

        super().__init__()

        self.encoder = nn.Sequential(
            nn.Linear(input_size, 8),
            nn.ReLU(),
            nn.Linear(8, 4),
            nn.ReLU()
        )

        self.decoder = nn.Sequential(
            nn.Linear(4, 8),
            nn.ReLU(),
            nn.Linear(8, input_size)
        )

    def forward(self, x):

        encoded = self.encoder(x)

        decoded = self.decoder(
            encoded
        )

        return decoded


def load_metadata():

    current_directory = os.path.dirname(
        os.path.abspath(__file__)
    )

    metadata_path = os.path.join(
        current_directory,
        "metadata.json"
    )

    with open(
            metadata_path,
            "r",
            encoding="utf-8"
    ) as file:

        return json.load(file)


def load_scaler():

    current_directory = os.path.dirname(
        os.path.abspath(__file__)
    )

    scaler_path = os.path.join(
        current_directory,
        "scaler.joblib"
    )

    return joblib.load(
        scaler_path
    )


def load_model(input_size):

    current_directory = os.path.dirname(
        os.path.abspath(__file__)
    )

    model_path = os.path.join(
        current_directory,
        "autoencoder_model.pt"
    )

    model = Autoencoder(
        input_size
    )

    model.load_state_dict(
        torch.load(
            model_path,
            map_location="cpu"
        )
    )

    model.eval()

    return model


def prepare_input():

    input_data = {
        "failed_attempts": 18,
        "successful_attempts": 1,
        "request_count": 120,
        "response_size": 5000,
        "source_port": 54321,
        "destination_port": 22,
        "protocol": 1,
        "suspicious": 1,
        "unauthorized": 1,
        "risk_score": 100
    }

    return pd.DataFrame(
        [input_data],
        columns=FEATURE_COLUMNS
    ).astype(float)


def calculate_reconstruction_error(
        model,
        input_data
):

    input_tensor = torch.tensor(
        input_data,
        dtype=torch.float32
    )

    with torch.no_grad():

        reconstructed = model(
            input_tensor
        )

    error = torch.mean(
        (
                reconstructed
                - input_tensor
        ) ** 2
    )

    return float(
        error.item()
    )


def main():

    print()
    print("======================================")
    print(" SENTINEL Autoencoder Prediction Test")
    print("======================================")
    print()

    metadata = load_metadata()

    scaler = load_scaler()

    input_data = prepare_input()

    scaled_input = scaler.transform(
        input_data
    )

    model = load_model(
        metadata["input_size"]
    )

    reconstruction_error = (
        calculate_reconstruction_error(
            model,
            scaled_input
        )
    )

    threshold = float(
        metadata["anomaly_threshold"]
    )

    print(
        "Reconstruction Error:",
        round(
            reconstruction_error,
            8
        )
    )

    print(
        "Anomaly Threshold:",
        round(
            threshold,
            8
        )
    )

    print()

    if reconstruction_error > threshold:

        print(
            "Result: ANOMALY DETECTED"
        )

    else:

        print(
            "Result: NORMAL ACTIVITY"
        )


if __name__ == "__main__":
    main()