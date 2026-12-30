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


def load_model():

    current_directory = os.path.dirname(
        os.path.abspath(__file__)
    )

    model_path = os.path.join(
        current_directory,
        "isolation_forest_model.joblib"
    )

    return joblib.load(
        model_path
    )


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
    )


def main():

    print()
    print("======================================")
    print(" SENTINEL Isolation Forest Test")
    print("======================================")
    print()

    model = load_model()

    input_data = prepare_input()

    prediction = model.predict(
        input_data
    )[0]

    anomaly_score = model.decision_function(
        input_data
    )[0]

    raw_score = model.score_samples(
        input_data
    )[0]

    print(
        "Raw Prediction:",
        int(prediction)
    )

    print(
        "Anomaly Score:",
        round(
            float(anomaly_score),
            6
        )
    )

    print(
        "Score Sample:",
        round(
            float(raw_score),
            6
        )
    )

    print()

    if prediction == -1:

        print(
            "Result: ANOMALY DETECTED"
        )

    else:

        print(
            "Result: NORMAL ACTIVITY"
        )


if __name__ == "__main__":
    main()