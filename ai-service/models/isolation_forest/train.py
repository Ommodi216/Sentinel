import json
import os

import joblib
import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)


RANDOM_STATE = 42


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


TARGET_COLUMN = "attack"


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

    dataset["protocol"] = (
        dataset["protocol"]
        .str.upper()
        .map(protocol_mapping)
        .fillna(0)
    )

    X = dataset[FEATURE_COLUMNS]

    y = dataset[TARGET_COLUMN]

    return X, y


def train_model(X):

    model = IsolationForest(
        n_estimators=200,
        contamination=0.25,
        max_samples="auto",
        random_state=RANDOM_STATE,
        n_jobs=-1
    )

    model.fit(X)

    return model


def evaluate_model(
        model,
        X,
        y
):

    predictions = model.predict(
        X
    )

    # Isolation Forest:
    #  1  = normal
    # -1  = anomaly
    #
    # Convert:
    # normal  → 0
    # anomaly → 1

    anomaly_predictions = (
            predictions == -1
    ).astype(int)

    accuracy = accuracy_score(
        y,
        anomaly_predictions
    )

    precision = precision_score(
        y,
        anomaly_predictions,
        zero_division=0
    )

    recall = recall_score(
        y,
        anomaly_predictions,
        zero_division=0
    )

    f1 = f1_score(
        y,
        anomaly_predictions,
        zero_division=0
    )

    matrix = confusion_matrix(
        y,
        anomaly_predictions
    )

    anomaly_count = int(
        (predictions == -1).sum()
    )

    normal_count = int(
        (predictions == 1).sum()
    )

    return {
        "accuracy": round(
            float(accuracy),
            4
        ),
        "precision": round(
            float(precision),
            4
        ),
        "recall": round(
            float(recall),
            4
        ),
        "f1_score": round(
            float(f1),
            4
        ),
        "confusion_matrix": matrix.tolist(),
        "detected_anomalies": anomaly_count,
        "detected_normal": normal_count
    }


def save_model(model):

    current_directory = os.path.dirname(
        os.path.abspath(__file__)
    )

    model_path = os.path.join(
        current_directory,
        "isolation_forest_model.joblib"
    )

    joblib.dump(
        model,
        model_path
    )

    return model_path


def save_metrics(metrics):

    current_directory = os.path.dirname(
        os.path.abspath(__file__)
    )

    metrics_path = os.path.join(
        current_directory,
        "metrics.json"
    )

    with open(
            metrics_path,
            "w",
            encoding="utf-8"
    ) as file:

        json.dump(
            metrics,
            file,
            indent=4
        )

    return metrics_path


def main():

    print()
    print("======================================")
    print(" SENTINEL Isolation Forest Training")
    print("======================================")
    print()

    dataset = load_dataset()

    print()
    print("Dataset shape:")
    print(dataset.shape)

    X, y = prepare_features(
        dataset
    )

    print()
    print("Features:")
    print(list(X.columns))

    print()
    print("Target distribution:")
    print(y.value_counts())

    model = train_model(
        X
    )

    print()
    print(
        "Isolation Forest training completed."
    )

    metrics = evaluate_model(
        model,
        X,
        y
    )

    print()
    print("===== ANOMALY DETECTION EVALUATION =====")

    print(
        f"Accuracy : {metrics['accuracy']}"
    )

    print(
        f"Precision: {metrics['precision']}"
    )

    print(
        f"Recall   : {metrics['recall']}"
    )

    print(
        f"F1 Score : {metrics['f1_score']}"
    )

    print()
    print("Confusion Matrix:")

    print(
        metrics["confusion_matrix"]
    )

    print()
    print(
        "Detected anomalies:",
        metrics["detected_anomalies"]
    )

    print(
        "Detected normal:",
        metrics["detected_normal"]
    )

    model_path = save_model(
        model
    )

    metrics_path = save_metrics(
        metrics
    )

    print()
    print("Model saved:")
    print(model_path)

    print()
    print("Metrics saved:")
    print(metrics_path)

    print()
    print(
        "Isolation Forest training pipeline "
        "completed successfully."
    )


if __name__ == "__main__":
    main()