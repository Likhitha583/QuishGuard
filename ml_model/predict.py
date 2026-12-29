"""
ml_model/predict.py
===================
ML inference module for QuishGuard phishing detection.

Public API (signature unchanged):
    predict_phishing(url) -> dict

New keys in return dict (additive, non-breaking):
    model_version        : str   – model name from metadata.json
    feature_drift_warning: bool  – True if any feature is out of expected range
"""
from __future__ import annotations

import json
import logging
import math
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from ml_model.feature_extraction import extract_features, FEATURE_COLUMNS

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODEL_PATH    = PROJECT_ROOT / "models" / "phishing_model.joblib"
METADATA_PATH = PROJECT_ROOT / "models" / "metadata.json"

_model = None
_metadata: dict = {}

# Ratio features that must stay in [0.0, 1.0]
_RATIO_FEATURES: frozenset[str] = frozenset({
    "digit_to_length_ratio",
    "specialchar_to_length_ratio",
    "is_https",
    "is_domain_ip",
})


def _load_metadata() -> dict:
    global _metadata
    if _metadata:
        return _metadata
    if METADATA_PATH.exists():
        try:
            _metadata = json.loads(METADATA_PATH.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning("Could not load metadata.json: %s", exc)
            _metadata = {}
    return _metadata


def load_model():
    global _model
    if _model is None:
        if not MODEL_PATH.exists():
            raise FileNotFoundError(
                "Trained model not found. Run ml_model.train first."
            )
        _model = joblib.load(MODEL_PATH)
    return _model


def _check_feature_drift(features: dict[str, float]) -> bool:
    for col in FEATURE_COLUMNS:
        v = features.get(col, 0.0)
        if isinstance(v, float) and math.isnan(v):
            return True
        if col in _RATIO_FEATURES and not (0.0 <= float(v) <= 1.0):
            return True
    return False


def predict_phishing(url) -> dict:
    """
    Predict whether a URL is phishing.

    Returns:
        {
            "available":             bool,
            "prob_phishing":         float,
            "label":                 str,
            "model_version":         str,
            "feature_drift_warning": bool,
        }
    """
    meta = _load_metadata()
    model_version = str(meta.get("model_name", "unknown"))

    # --- Input guard ---
    if url is None:
        return {
            "available": False,
            "prob_phishing": 0.0,
            "label": "unavailable",
            "error": "None input",
            "model_version": model_version,
            "feature_drift_warning": False,
        }
    if isinstance(url, float) and math.isnan(url):
        return {
            "available": False,
            "prob_phishing": 0.0,
            "label": "unavailable",
            "error": "NaN input",
            "model_version": model_version,
            "feature_drift_warning": False,
        }
    if not isinstance(url, str) or not url.strip():
        return {
            "available": False,
            "prob_phishing": 0.0,
            "label": "unavailable",
            "error": "Invalid or empty URL",
            "model_version": model_version,
            "feature_drift_warning": False,
        }

    url = url.strip()

    try:
        features = extract_features(url)
        drift_warning = _check_feature_drift(features)

        input_data = np.array(
            [[features[col] for col in FEATURE_COLUMNS]],
            dtype=np.float32,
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
            "model_version": model_version,
            "feature_drift_warning": drift_warning,
        }

    except Exception as error:
        logger.warning("predict_phishing failed for %r: %s", url[:80], error)
        return {
            "available": False,
            "prob_phishing": 0.0,
            "label": "unavailable",
            "error": str(error),
            "model_version": model_version,
            "feature_drift_warning": False,
        }
