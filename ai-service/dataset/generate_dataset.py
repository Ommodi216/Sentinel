import os

import numpy as np
import pandas as pd


RANDOM_SEED = 42
NUM_SAMPLES = 5000

np.random.seed(RANDOM_SEED)


def generate_dataset():

    rows = []

    for _ in range(NUM_SAMPLES):

        # Decide whether this event represents
        # normal or suspicious/attack activity.
        is_attack = np.random.random() < 0.25

        if is_attack:

            # Attack traffic characteristics
            failed_attempts = np.random.randint(10, 40)
            successful_attempts = np.random.randint(0, 3)
            request_count = np.random.randint(80, 250)
            response_size = np.random.randint(500, 10000)

            source_port = np.random.randint(
                1024,
                65535
            )

            destination_port = np.random.choice([
                22,
                23,
                3306,
                5432,
                8080
            ])

            protocol = np.random.choice([
                "TCP",
                "UDP"
            ])

            suspicious = 1
            unauthorized = np.random.choice(
                [0, 1],
                p=[0.25, 0.75]
            )

        else:

            # Normal traffic characteristics
            failed_attempts = np.random.poisson(2)
            successful_attempts = np.random.poisson(3)
            request_count = np.random.poisson(20)
            response_size = np.random.randint(
                100,
                5000
            )

            source_port = np.random.randint(
                1024,
                65535
            )

            destination_port = np.random.choice([
                80,
                443,
                8080
            ])

            protocol = np.random.choice(
                ["TCP", "UDP", "ICMP"],
                p=[0.70, 0.20, 0.10]
            )

            suspicious = 0

            unauthorized = np.random.choice(
                [0, 1],
                p=[0.98, 0.02]
            )

        # Risk score
        risk_score = (
                failed_attempts * 4
                + request_count * 0.4
                + unauthorized * 30
                + suspicious * 25
        )

        risk_score = min(
            round(risk_score, 2),
            100
        )

        # Final label
        attack = 1 if is_attack else 0

        rows.append({
            "failed_attempts": failed_attempts,
            "successful_attempts": successful_attempts,
            "request_count": request_count,
            "response_size": response_size,
            "source_port": source_port,
            "destination_port": destination_port,
            "protocol": protocol,
            "suspicious": suspicious,
            "unauthorized": unauthorized,
            "risk_score": risk_score,
            "attack": attack
        })

    return pd.DataFrame(rows)


def main():

    dataset = generate_dataset()

    output_directory = os.path.dirname(
        os.path.abspath(__file__)
    )

    output_file = os.path.join(
        output_directory,
        "cybersecurity_dataset.csv"
    )

    dataset.to_csv(
        output_file,
        index=False
    )

    print("======================================")
    print(" SENTINEL Dataset Generation")
    print("======================================")
    print()

    print("Dataset created successfully!")
    print()

    print("Rows:", len(dataset))
    print("Columns:", len(dataset.columns))
    print()

    print("Attack distribution:")
    print(
        dataset["attack"].value_counts()
    )

    print()

    print("Attack percentage:")
    print(
        dataset["attack"].value_counts(
            normalize=True
        ).mul(100).round(2)
    )

    print()

    print("Saved to:")
    print(output_file)


if __name__ == "__main__":
    main()