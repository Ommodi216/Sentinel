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
        "lightgbm_model.joblib"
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
    print(" SENTINEL LightGBM Prediction Test")
    print("======================================")
    print()

    model = load_model()

    input_data = prepare_input()

    prediction = model.predict(
        input_data
    )[0]

    probability = model.predict_proba(
        input_data
    )[0][1]

    print(
        "Prediction:",
        int(prediction)
    )

    print(
        "Attack Probability:",
        round(
            float(probability),
            4
        )
    )

    if prediction == 1:

        print(
            "Result: ATTACK DETECTED"
        )

    else:

        print(
            "Result: NORMAL ACTIVITY"
        )


if __name__ == "__main__":
    main()