import json
import os

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn

from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split


RANDOM_STATE = 42

EPOCHS = 50
BATCH_SIZE = 64
LEARNING_RATE = 0.001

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


def load_dataset():

    current_directory = os.path.dirname(
        os.path.abspath(__file__)
    )

    dataset_path = os.path.abspath(
        os.path.join(
            current_directory,
            "..",
            "..",
            "dataset",
            "cybersecurity_dataset.csv"
        )
    )

    print("Loading dataset:")
    print(dataset_path)

    dataset = pd.read_csv(
        dataset_path
    )

    return dataset

def prepare_features(dataset):

    protocol_mapping = {
        "TCP": 1,
        "UDP": 2,
        "ICMP": 3
    }

    data = dataset.copy()

    protocol_column = data["protocol"]

    if protocol_column.dtype == "object":

        data["protocol"] = (
            protocol_column
            .str.upper()
            .map(protocol_mapping)
            .fillna(0)
        )

    else:

        data["protocol"] = (
            pd.to_numeric(
                protocol_column,
                errors="coerce"
            )
            .fillna(0)
        )

    X = data[
        FEATURE_COLUMNS
    ].astype(float)

    return X


def train_model(
        X_train
):

    input_size = X_train.shape[1]

    model = Autoencoder(
        input_size
    )

    criterion = nn.MSELoss()

    optimizer = torch.optim.Adam(
        model.parameters(),
        lr=LEARNING_RATE
    )

    X_tensor = torch.tensor(
        X_train,
        dtype=torch.float32
    )

    dataset = torch.utils.data.TensorDataset(
        X_tensor
    )

    dataloader = torch.utils.data.DataLoader(
        dataset,
        batch_size=BATCH_SIZE,
        shuffle=True
    )

    model.train()

    for epoch in range(
            EPOCHS
    ):

        total_loss = 0.0

        for batch in dataloader:

            inputs = batch[0]

            optimizer.zero_grad()

            outputs = model(
                inputs
            )

            loss = criterion(
                outputs,
                inputs
            )

            loss.backward()

            optimizer.step()

            total_loss += (
                    loss.item()
                    * len(inputs)
            )

        average_loss = (
                total_loss
                / len(X_train)
        )

        if (
                epoch == 0
                or (epoch + 1) % 10 == 0
        ):

            print(
                f"Epoch {epoch + 1:02d}/{EPOCHS} "
                f"- Loss: {average_loss:.6f}"
            )

    return model


def calculate_reconstruction_errors(
        model,
        X
):

    model.eval()

    X_tensor = torch.tensor(
        X,
        dtype=torch.float32
    )

    with torch.no_grad():

        reconstructed = model(
            X_tensor
        )

    errors = torch.mean(
        (
                reconstructed
                - X_tensor
        ) ** 2,
        dim=1
    )

    return errors.numpy()


def save_model(
        model
):

    current_directory = os.path.dirname(
        os.path.abspath(__file__)
    )

    model_path = os.path.join(
        current_directory,
        "autoencoder_model.pt"
    )

    torch.save(
        model.state_dict(),
        model_path
    )

    return model_path


def save_scaler(
        scaler
):

    current_directory = os.path.dirname(
        os.path.abspath(__file__)
    )

    scaler_path = os.path.join(
        current_directory,
        "scaler.joblib"
    )

    joblib.dump(
        scaler,
        scaler_path
    )

    return scaler_path


def save_metadata(
        threshold,
        input_size,
        normal_training_samples
):

    current_directory = os.path.dirname(
        os.path.abspath(__file__)
    )

    metadata_path = os.path.join(
        current_directory,
        "metadata.json"
    )

    metadata = {
        "input_size": int(
            input_size
        ),
        "epochs": EPOCHS,
        "batch_size": BATCH_SIZE,
        "learning_rate": LEARNING_RATE,
        "anomaly_threshold": round(
            float(threshold),
            8
        ),
        "normal_training_samples": int(
            normal_training_samples
        ),
        "feature_columns": FEATURE_COLUMNS
    }

    with open(
            metadata_path,
            "w",
            encoding="utf-8"
    ) as file:

        json.dump(
            metadata,
            file,
            indent=4
        )

    return metadata_path


def main():

    print()
    print("======================================")
    print(" SENTINEL Autoencoder Training")
    print("======================================")
    print()

    dataset = load_dataset()

    print()
    print("Dataset shape:")
    print(dataset.shape)

    X = prepare_features(
        dataset
    )

    print()
    print("Features:")
    print(list(X.columns))

    # Autoencoder is trained only on
    # normal samples.
    normal_data = dataset[
        dataset["attack"] == 0
        ].copy()

    X_normal = prepare_features(
        normal_data
    )

    print()
    print(
        "Normal training samples:",
        len(X_normal)
    )

    X_train, X_test = train_test_split(
        X_normal,
        test_size=0.20,
        random_state=RANDOM_STATE
    )

    scaler = StandardScaler()

    X_train_scaled = scaler.fit_transform(
        X_train
    )

    X_test_scaled = scaler.transform(
        X_test
    )

    print()
    print(
        "Training samples:",
        len(X_train_scaled)
    )

    print(
        "Validation samples:",
        len(X_test_scaled)
    )

    model = train_model(
        X_train_scaled
    )

    print()
    print(
        "Autoencoder training completed."
    )

    training_errors = (
        calculate_reconstruction_errors(
            model,
            X_train_scaled
        )
    )

    validation_errors = (
        calculate_reconstruction_errors(
            model,
            X_test_scaled
        )
    )

    # Threshold is calculated from
    # normal validation reconstruction errors.
    threshold = float(
        np.percentile(
            validation_errors,
            95
        )
    )

    detected_anomalies = (
            validation_errors > threshold
    )

    anomaly_count = int(
        detected_anomalies.sum()
    )

    normal_count = int(
        len(validation_errors)
        - anomaly_count
    )

    print()
    print(
        "===== AUTOENCODER EVALUATION ====="
    )

    print(
        "Training Reconstruction Error:",
        round(
            float(
                np.mean(training_errors)
            ),
            8
        )
    )

    print(
        "Validation Reconstruction Error:",
        round(
            float(
                np.mean(validation_errors)
            ),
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

    print(
        "Validation Anomalies:",
        anomaly_count
    )

    print(
        "Validation Normal:",
        normal_count
    )

    model_path = save_model(
        model
    )

    scaler_path = save_scaler(
        scaler
    )

    metadata_path = save_metadata(
        threshold,
        X_train_scaled.shape[1],
        len(X_train_scaled)
    )

    print()
    print("Model saved:")
    print(model_path)

    print()
    print("Scaler saved:")
    print(scaler_path)

    print()
    print("Metadata saved:")
    print(metadata_path)

    print()
    print(
        "Autoencoder training pipeline "
        "completed successfully."
    )


if __name__ == "__main__":
    main()