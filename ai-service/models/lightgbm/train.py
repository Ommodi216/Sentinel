import json
import os

import joblib
import pandas as pd

from lightgbm import LGBMClassifier

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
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


def train_model(X_train, y_train):

    model = LGBMClassifier(
        n_estimators=200,
        max_depth=6,
        learning_rate=0.05,
        subsample=0.8,
        colsample_bytree=0.8,
        objective="binary",
        random_state=RANDOM_STATE,
        verbosity=-1
    )

    model.fit(
        X_train,
        y_train
    )

    return model


def evaluate_model(
        model,
        X_test,
        y_test
):

    predictions = model.predict(
        X_test
    )

    probabilities = model.predict_proba(
        X_test
    )[:, 1]

    accuracy = accuracy_score(
        y_test,
        predictions
    )

    precision = precision_score(
        y_test,
        predictions,
        zero_division=0
    )

    recall = recall_score(
        y_test,
        predictions,
        zero_division=0
    )

    f1 = f1_score(
        y_test,
        predictions,
        zero_division=0
    )

    roc_auc = roc_auc_score(
        y_test,
        probabilities
    )

    matrix = confusion_matrix(
        y_test,
        predictions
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
        "roc_auc": round(
            float(roc_auc),
            4
        ),
        "confusion_matrix": matrix.tolist()
    }


def save_model(model):

    current_directory = os.path.dirname(
        os.path.abspath(__file__)
    )

    model_path = os.path.join(
        current_directory,
        "lightgbm_model.joblib"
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
    print(" SENTINEL LightGBM Training")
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

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=RANDOM_STATE,
        stratify=y
    )

    print()
    print(
        "Training samples:",
        len(X_train)
    )

    print(
        "Testing samples:",
        len(X_test)
    )

    model = train_model(
        X_train,
        y_train
    )

    print()
    print(
        "LightGBM training completed."
    )

    metrics = evaluate_model(
        model,
        X_test,
        y_test
    )

    print()
    print("===== MODEL EVALUATION =====")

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

    print(
        f"ROC-AUC  : {metrics['roc_auc']}"
    )

    print()
    print("Confusion Matrix:")

    print(
        metrics["confusion_matrix"]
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
        "LightGBM training pipeline "
        "completed successfully."
    )


if __name__ == "__main__":
    main()