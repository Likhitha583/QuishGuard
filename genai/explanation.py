
import os
import json
from pathlib import Path

from dotenv import load_dotenv
from google import genai


# Load API key from project root .env file
PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

API_KEY = os.getenv("GEMINI_API_KEY")

client = genai.Client(api_key=API_KEY) if API_KEY else None


def fallback_explanation(score_result):
    verdict = score_result.get("verdict", "Unknown")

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
                "Stay alert for unexpected payment requests."
            ]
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
                "Do not proceed if you notice unusual requests."
            ]
        }

    return {
        "explanation": (
            "This URL has been classified as dangerous by the "
            "security checks. Avoid opening it."
        ),
        "recommendations": [
            "Do not open this link.",
            "Never enter passwords or banking details.",
            "Report the suspicious link if appropriate."
        ]
    }


def generate_explanation(score_result):

    required_fields = [
        "verdict",
        "risk_score",
        "rule_hits",
        "intel_summary"
    ]

    if not isinstance(score_result, dict):
        return fallback_explanation({})

    if any(field not in score_result for field in required_fields):
        return fallback_explanation(score_result)

    if client is None:
        return fallback_explanation(score_result)

    verdict = score_result["verdict"]
    risk_score = score_result["risk_score"]
    rule_hits = score_result["rule_hits"]
    intel_summary = score_result["intel_summary"]

    prompt = f"""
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
    """

    try:
        response = client.models.generate_content(
            model="gemini-3.5-flash-lite",
            contents=prompt,
            config={
                "response_mime_type": "application/json"
            }
        )

        if not response.text:
            return fallback_explanation(score_result)

        result = json.loads(response.text)

        explanation = result.get("explanation")
        recommendations = result.get("recommendations")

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
            return fallback_explanation(score_result)

        return {
            "explanation": explanation.strip(),
            "recommendations": recommendations
        }

    except Exception:
        return fallback_explanation(score_result)
