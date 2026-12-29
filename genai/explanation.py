import json
import logging
import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from google import genai


logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ENV_PATH = PROJECT_ROOT / ".env"

FALLBACK_MODELS: tuple[str, ...] = (
    "gemini-3.5-flash-lite",
    "gemini-3.1-flash-lite",
    "gemini-2.5-flash-lite",
    "gemini-2.5-flash",
)


def _get_api_key() -> str | None:
    load_dotenv(ENV_PATH, override=False)
    key = os.getenv("GEMINI_API_KEY")
    if key and key.strip():
        return key.strip()
    return None


def fallback_explanation(score_result: dict[str, Any]) -> dict[str, Any]:
    verdict = str(score_result.get("verdict", "Unknown"))

    if verdict == "Safe":
        return {
            "explanation": (
                "No major security threats were identified by the "
                "available checks. However, always verify the website "
                "before sharing personal information."
            ),
            "recommendations": [
                "Check the website address carefully.",
                "Avoid sharing sensitive information unnecessarily.",
                "Stay alert for unexpected payment requests.",
            ],
        }

    if verdict == "Suspicious":
        return {
            "explanation": (
                "This URL has some suspicious characteristics "
                "and should be treated with caution."
            ),
            "recommendations": [
                "Avoid entering passwords or personal information.",
                "Verify the website through its official source.",
                "Do not proceed if you notice unusual requests.",
            ],
        }

    return {
        "explanation": (
            "This URL has been classified as dangerous by the "
            "security checks. Avoid opening it."
        ),
        "recommendations": [
            "Do not open this link.",
            "Never enter passwords or banking details.",
            "Report the suspicious link if appropriate.",
        ],
    }


def _build_prompt(score_result: dict[str, Any]) -> str:
    verdict = score_result["verdict"]
    risk_score = score_result["risk_score"]
    rule_hits = score_result["rule_hits"]
    intel_summary = score_result["intel_summary"]

    return f"""
You are a cybersecurity assistant for QuishGuard.

Explain the following URL security analysis in simple English.

Actual security findings:
Verdict: {verdict}
Risk Score: {risk_score}/100
Detected Rules: {rule_hits}
Threat Intelligence: {intel_summary}

Instructions:
1. Explain why the URL received this verdict.
2. Use only the supplied security findings.
3. Do not invent threats or security checks.
4. Give exactly 2 or 3 practical safety recommendations.
5. Keep the explanation short and understandable.

Return ONLY valid JSON in this exact structure:

{{
    "explanation": "A short explanation of the security result.",
    "recommendations": [
        "First safety recommendation",
        "Second safety recommendation",
        "Third safety recommendation"
    ]
}}
""".strip()


def _parse_valid_payload(raw_text: str) -> dict[str, Any] | None:
    parsed = json.loads(raw_text)
    if not isinstance(parsed, dict):
        return None

    explanation = parsed.get("explanation")
    recommendations = parsed.get("recommendations")

    if (
        not isinstance(explanation, str)
        or not explanation.strip()
        or not isinstance(recommendations, list)
        or not 2 <= len(recommendations) <= 3
        or not all(
            isinstance(item, str) and item.strip()
            for item in recommendations
        )
    ):
        return None

    return {
        "explanation": explanation.strip(),
        "recommendations": [item.strip() for item in recommendations],
    }


def generate_explanation(score_result: dict[str, Any]) -> dict[str, Any]:
    required_fields = (
        "verdict",
        "risk_score",
        "rule_hits",
        "intel_summary",
    )

    if not isinstance(score_result, dict):
        return fallback_explanation({})

    if any(field not in score_result for field in required_fields):
        return fallback_explanation(score_result)

    api_key = _get_api_key()
    if not api_key:
        return fallback_explanation(score_result)

    prompt = _build_prompt(score_result)
    client = genai.Client(api_key=api_key)

    for model_name in FALLBACK_MODELS:
        try:
            response = client.models.generate_content(
                model=model_name,
                contents=prompt,
                config={"response_mime_type": "application/json"},
            )
            raw_text = getattr(response, "text", None)
            if not raw_text:
                continue

            validated = _parse_valid_payload(raw_text)
            if validated is not None:
                return validated
        except Exception as exc:
            logger.warning("Gemini model %s failed: %s", model_name, exc)
            continue

    return fallback_explanation(score_result)