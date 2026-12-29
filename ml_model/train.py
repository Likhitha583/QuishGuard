import json
import random
from pathlib import Path
import joblib
import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)

from ml_model.preprocessing import get_dataset_files, clean_dataframe
from ml_model.feature_extraction import extract_features, FEATURE_COLUMNS


PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODEL_DIR = PROJECT_ROOT / "models"

SAMPLE_SIZE = 50_000
RANDOM_STATE = 42
CHUNK_SIZE = 50_000


def create_sample():
    """
    Create a reproducible random sample using reservoir sampling.
    Avoids loading all 6 million URLs into memory.
    """

    rng = random.Random(RANDOM_STATE)
    sample = []
    seen = 0

    for file in get_dataset_files():
        print(f"Sampling from {file.name}")

        for chunk in pd.read_csv(
            file,
            usecols=["url", "label"],
            chunksize=CHUNK_SIZE,
        ):
            chunk = clean_dataframe(
                chunk.assign(tld="unknown")
            )

            for url, label in chunk[["url", "label"]].itertuples(
                index=False, name=None
            ):
                seen += 1
                item = (url, int(label))

                if len(sample) < SAMPLE_SIZE:
                    sample.append(item)
                else:
                    position = rng.randrange(seen)
                    if position < SAMPLE_SIZE:
                        sample[position] = item

    if len(sample) < SAMPLE_SIZE:
        print("Warning: dataset contains fewer records than requested.")

    return sample


def build_features(sample):
    """
    Convert sampled URLs into numerical feature rows.
    """

    rows = []

    for index, (url, label) in enumerate(sample):
        features = extract_features(url)
        rows.append([features[col] for col in FEATURE_COLUMNS])

        if (index + 1) % 10_000 == 0:
            print(f"Extracted features: {index + 1}")

    X = np.asarray(rows, dtype=np.float32)
    y = np.asarray([label for _, label in sample], dtype=np.int8)

    return X, y


def main():
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    print("\nSTEP 1: Creating dataset sample")
    sample = create_sample()
    print("Sample size:", len(sample))

    print("\nSTEP 2: Extracting URL features")
    X, y = build_features(sample)

    print("\nLabel distribution:")
    print(pd.Series(y).value_counts().sort_index())

    print("\nSTEP 3: Splitting dataset")

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        random_state=RANDOM_STATE,
        stratify=y,
    )

    models = {
        "Logistic Regression": make_pipeline(
            StandardScaler(),
            LogisticRegression(
                max_iter=300,
                class_weight="balanced",
                random_state=RANDOM_STATE,
            ),
        ),

        "Decision Tree": DecisionTreeClassifier(
            max_depth=20,
            min_samples_leaf=5,
            class_weight="balanced",
            random_state=RANDOM_STATE,
        ),

        "Random Forest": RandomForestClassifier(
            n_estimators=50,
            max_depth=20,
            min_samples_leaf=5,
            max_features="sqrt",
            class_weight="balanced",
            n_jobs=2,
            random_state=RANDOM_STATE,
        ),
    }

    results = []
    best_f1 = -1
    best_name = None
    best_model = None

    print("\nSTEP 4: Training and evaluating models")

    for name, model in models.items():
        print(f"\nTraining {name}...")

        model.fit(X_train, y_train)
        predictions = model.predict(X_test)

        precision = precision_score(
            y_test, predictions, pos_label=1, zero_division=0
        )
        recall = recall_score(
            y_test, predictions, pos_label=1, zero_division=0
        )
        f1 = f1_score(
            y_test, predictions, pos_label=1, zero_division=0
        )
        accuracy = accuracy_score(y_test, predictions)

        print("Accuracy:", round(accuracy, 4))
        print("Precision:", round(precision, 4))
        print("Phishing recall:", round(recall, 4))
        print("F1-score:", round(f1, 4))
        print("Confusion matrix:")
        print(confusion_matrix(y_test, predictions))

        results.append({
            "model": name,
            "accuracy": accuracy,
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
        })

        if f1 > best_f1:
            best_f1 = f1
            best_name = name
            best_model = model

    print("\nSTEP 5: Saving best model")

    joblib.dump(best_model, MODEL_DIR / "phishing_model.joblib")

    metadata = {
        "model_name": best_name,
        "features": FEATURE_COLUMNS,
        "label_mapping": {
            "0": "legitimate",
            "1": "phishing",
        },
        "positive_class": 1,
        "sample_size": len(sample),
        "random_state": RANDOM_STATE,
        "selection_metric": "f1_score",
        "metrics": results,
    }

    with open(MODEL_DIR / "metadata.json", "w") as file:
        json.dump(metadata, file, indent=4)

    print("Best model:", best_name)
    print("Model saved:", MODEL_DIR / "phishing_model.joblib")
    print("Metadata saved:", MODEL_DIR / "metadata.json")

    print("\nMODEL COMPARISON")
    print(pd.DataFrame(results).to_string(index=False))


if __name__ == "__main__":
    main()
