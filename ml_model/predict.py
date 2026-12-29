from pathlib import Path
import numpy as np
import joblib
import pandas as pd

from ml_model.feature_extraction import (
    extract_features,
    FEATURE_COLUMNS,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODEL_PATH = PROJECT_ROOT / "models" / "phishing_model.joblib"

_model = None


def load_model():
    """Load the trained model once and reuse it."""

    global _model

    if _model is None:
        if not MODEL_PATH.exists():
            raise FileNotFoundError(
                "Trained model not found. Run ml_model.train first."
            )

        _model = joblib.load(MODEL_PATH)

    return _model


def predict_phishing(url):
    """
    Predict whether a URL belongs to the malicious class.

    Returns:
        {
            "available": True,
            "prob_phishing": 0.82,
            "label": "phishing"
        }
    """

    try:
        if not isinstance(url, str) or not url.strip():
            return {
                "available": False,
                "prob_phishing": None,
                "label": "unavailable",
                "error": "Invalid or empty URL"
            }

        url = url.strip()

        features = extract_features(url)

        # Keep feature order identical to training
        input_data = np.array(
        [[features[column] for column in FEATURE_COLUMNS]],
        dtype=np.float32
        )

        model = load_model()

        probability = float(
            model.predict_proba(input_data)[0][
                list(model.classes_).index(1)
            ]
        )

        prediction = "phishing" if probability >= 0.5 else "legitimate"

        return {
            "available": True,
            "prob_phishing": round(probability, 4),
            "label": prediction,
        }

    except Exception as error:
        return {
            "available": False,
            "prob_phishing": None,
            "label": "unavailable",
            "error": str(error),
        }
