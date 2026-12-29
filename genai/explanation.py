"""
genai/explanation.py
====================
Evidence-grounded GenAI explanation generator for QuishGuard.

Public API (signature unchanged):
    generate_explanation(score_result: dict) -> dict

Reads optional keys from score_result:
    language           : "en" | "te" | "hi"  (default "en")
    redirect_analysis  : dict
    dns_intel          : dict
    model_version      : str
    feature_drift_warning : bool
"""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from google import genai

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ENV_PATH     = PROJECT_ROOT / ".env"

FALLBACK_MODELS: tuple[str, ...] = (
    "gemini-2.5-flash",
    "gemini-2.5-flash-lite",
    "gemini-2.0-flash",
    "gemini-1.5-flash",
)

LANGUAGE_INSTRUCTIONS: dict[str, str] = {
    "en": "You MUST respond entirely in English.",
    "te": (
        "You MUST respond entirely in Telugu (తెలుగు). "
        "Keep all domain names, IP addresses, risk scores, and rule names "
        "in their original ASCII/Latin form unchanged."
    ),
    "hi": (
        "You MUST respond entirely in Hindi (हिन्दी). "
        "Keep all domain names, IP addresses, risk scores, and rule names "
        "in their original ASCII/Latin form unchanged."
    ),
}


def _get_api_key() -> str | None:
    load_dotenv(ENV_PATH, override=False)
    key = os.getenv("GEMINI_API_KEY")
    if key and key.strip():
        return key.strip()
    return None


# ---------------------------------------------------------------------------
# Fallback explanations (localized for all verdicts)
# ---------------------------------------------------------------------------

_FALLBACK_STRINGS: dict[str, dict[str, dict]] = {
    "en": {
        "Safe": {
            "explanation": (
                "No major security threats were identified by the available checks. "
                "Always verify the website before sharing personal information."
            ),
            "recommendations": [
                "Check the website address carefully.",
                "Avoid sharing sensitive information unnecessarily.",
                "Stay alert for unexpected payment requests.",
            ],
        },
        "Suspicious": {
            "explanation": (
                "This URL has suspicious characteristics and should be treated with caution."
            ),
            "recommendations": [
                "Avoid entering passwords or personal information.",
                "Verify the website through its official source.",
                "Do not proceed if you notice unusual requests.",
            ],
        },
        "Dangerous": {
            "explanation": "This URL has been classified as dangerous. Avoid opening it.",
            "recommendations": [
                "Do not open this link.",
                "Never enter passwords or banking details.",
                "Report the suspicious link if appropriate.",
            ],
        },
        "Needs Review": {
            "explanation": (
                "The security result is inconclusive. The URL could not be fully verified "
                "because some intelligence sources were unavailable or returned conflicting signals."
            ),
            "recommendations": [
                "Do not visit the URL until it has been verified through a trusted source.",
                "Check the URL against a reputable threat-intelligence service manually.",
                "Exercise extra caution if the URL was received unexpectedly.",
            ],
        },
    },
    "te": {
        "Safe": {
            "explanation": (
                "అందుబాటులో ఉన్న తనిఖీల ద్వారా ప్రధాన భద్రతా ముప్పులేవీ గుర్తించబడలేదు. "
                "వ్యక్తిగత సమాచారాన్ని పంచుకునే ముందు వెబ్‌సైట్‌ని ధృవీకరించండి."
            ),
            "recommendations": [
                "వెబ్‌సైట్ చిరునామాను జాగ్రత్తగా తనిఖీ చేయండి.",
                "అనవసరంగా సున్నితమైన సమాచారాన్ని పంచుకోవడం మానుకోండి.",
                "ఊహించని చెల్లింపు అభ్యర్థనల విషయంలో అప్రమత్తంగా ఉండండి.",
            ],
        },
        "Suspicious": {
            "explanation": (
                "ఈ URL అనుమానాస్పద లక్షణాలను కలిగి ఉంది; జాగ్రత్తగా వ్యవహరించండి."
            ),
            "recommendations": [
                "పాస్‌వర్డ్లు లేదా వ్యక్తిగత సమాచారం నమోదు చేయడం మానుకోండి.",
                "అధికారిక మూలం ద్వారా వెబ్‌సైట్‌ని ధృవీకరించండి.",
                "అసాధారణ అభ్యర్థనలు గమనించినట్లయితే ముందుకు వెళ్ళవద్దు.",
            ],
        },
        "Dangerous": {
            "explanation": "ఈ URL ప్రమాదకరమైనదిగా వర్గీకరించబడింది. దీన్ని తెరవకండి.",
            "recommendations": [
                "ఈ లింక్ తెరవకండి.",
                "పాస్‌వర్డ్లు లేదా బ్యాంకింగ్ వివరాలు ఎన్నడూ నమోదు చేయకండి.",
                "అవసరమైతే అనుమానాస్పద లింక్‌ను నివేదించండి.",
            ],
        },
        "Needs Review": {
            "explanation": (
                "భద్రతా ఫలితం నిర్ణయాత్మకంగా లేదు. కొన్ని మేధస్సు వనరులు అందుబాటులో లేనందున "
                "URL ని పూర్తిగా ధృవీకరించలేకపోయాం."
            ),
            "recommendations": [
                "విశ్వసనీయ మూలం ద్వారా ధృవీకరించే వరకు URL సందర్శించకండి.",
                "ప్రసిద్ధ ముప్పు-గుర్తింపు సేవ ద్వారా URL తనిఖీ చేయండి.",
                "URL అనూహ్యంగా వచ్చినట్లయితే అదనపు జాగ్రత్త వహించండి.",
            ],
        },
    },
    "hi": {
        "Safe": {
            "explanation": (
                "उपलब्ध जाँचों द्वारा कोई बड़ा सुरक्षा खतरा नहीं पाया गया। "
                "व्यक्तिगत जानकारी साझा करने से पहले वेबसाइट की पुष्टि करें।"
            ),
            "recommendations": [
                "वेबसाइट का पता ध्यान से जाँचें।",
                "अनावश्यक रूप से संवेदनशील जानकारी साझा करने से बचें।",
                "अप्रत्याशित भुगतान अनुरोधों के प्रति सतर्क रहें।",
            ],
        },
        "Suspicious": {
            "explanation": (
                "इस URL में संदिग्ध विशेषताएँ हैं; सावधानी बरतें।"
            ),
            "recommendations": [
                "पासवर्ड या व्यक्तिगत जानकारी दर्ज करने से बचें।",
                "आधिकारिक स्रोत से वेबसाइट की पुष्टि करें।",
                "असामान्य अनुरोध दिखने पर आगे न बढ़ें।",
            ],
        },
        "Dangerous": {
            "explanation": "इस URL को खतरनाक वर्गीकृत किया गया है। इसे न खोलें।",
            "recommendations": [
                "इस लिंक को न खोलें।",
                "कभी भी पासवर्ड या बैंकिंग विवरण दर्ज न करें।",
                "यदि उचित हो तो संदिग्ध लिंक की रिपोर्ट करें।",
            ],
        },
        "Needs Review": {
            "explanation": (
                "सुरक्षा परिणाम अनिर्णायक है। कुछ खुफिया स्रोत उपलब्ध न होने के कारण "
                "URL की पूरी तरह पुष्टि नहीं हो सकी।"
            ),
            "recommendations": [
                "किसी विश्वसनीय स्रोत से पुष्टि होने तक URL न खोलें।",
                "प्रतिष्ठित ख़तरा-जाँच सेवा के माध्यम से URL की जाँच करें।",
                "यदि URL अप्रत्याशित रूप से मिली हो तो अतिरिक्त सावधानी बरतें।",
            ],
        },
    },
}


def fallback_explanation(score_result: dict[str, Any], language: str | None = None) -> dict[str, Any]:
    verdict = str(score_result.get("verdict", "Unknown"))
    lang = str(language or score_result.get("language", "en")).lower()
    if lang not in _FALLBACK_STRINGS:
        lang = "en"

    # Map unknown verdicts to "Needs Review"
    key = verdict if verdict in _FALLBACK_STRINGS[lang] else "Needs Review"
    return dict(_FALLBACK_STRINGS[lang][key])


# ---------------------------------------------------------------------------
# Prompt builder
# ---------------------------------------------------------------------------

def _build_prompt(score_result: dict[str, Any]) -> str:
    verdict          = score_result.get("verdict", "Unknown")
    risk_score       = score_result.get("risk_score", 0)
    rule_hits        = score_result.get("rule_hits", [])
    intel_summary    = score_result.get("intel_summary", {})
    ml_signal        = score_result.get("ml_signal", {})
    redirect_analysis = score_result.get("redirect_analysis", {})
    dns_intel        = score_result.get("dns_intel", {})
    model_version    = score_result.get("model_version", "unknown")
    drift_warning    = score_result.get("feature_drift_warning", False)
    language         = str(score_result.get("language", "en")).lower()

    # Import RULE_WEIGHTS for enriching the prompt
    try:
        from detection.rule_engine import RULE_WEIGHTS
        weighted_rules = [
            f"{r} (weight {RULE_WEIGHTS.get(r, '?')})" for r in rule_hits
        ]
    except Exception:
        weighted_rules = list(rule_hits)

    # Redirect summary
    redirect_hops   = len(score_result.get("redirect_chain", []))
    scheme_downgrade = redirect_analysis.get("scheme_downgrade", False)
    risky_content    = redirect_analysis.get("risky_final_content", False)
    cross_domain     = redirect_analysis.get("cross_domain_hops", 0)

    # Intel summary
    freshness        = intel_summary.get("freshness", "mocked")
    vt_malicious     = (intel_summary.get("virustotal") or {}).get("malicious", 0)
    wr_threats       = (intel_summary.get("webrisk") or {}).get("threat_types", [])

    # DNS summary
    tls_valid        = dns_intel.get("tls_valid", None)
    mx_present       = dns_intel.get("mx_present", None)
    spf_present      = dns_intel.get("spf_present", None)
    dmarc_present    = dns_intel.get("dmarc_present", None)
    new_domain_hint  = dns_intel.get("is_newly_registered_hint", False)

    lang_instruction = LANGUAGE_INSTRUCTIONS.get(language, LANGUAGE_INSTRUCTIONS["en"])

    prompt = f"""
You are a cybersecurity assistant for QuishGuard.
{lang_instruction}
Do NOT use any other language in your response.

Explain the following URL security analysis in simple, clear language.

=== ACTUAL SECURITY FINDINGS (use ONLY these — do not invent threats) ===

Verdict          : {verdict}
Risk Score       : {risk_score}/100
ML Model         : {model_version}  |  Phishing Probability: {ml_signal.get("prob_phishing", "N/A")}
Feature Drift    : {"yes" if drift_warning else "no"}

Triggered Rules  : {", ".join(weighted_rules) if weighted_rules else "none"}

Redirect Hops    : {redirect_hops}
Cross-Domain Hops: {cross_domain}
Scheme Downgrade : {"yes" if scheme_downgrade else "no"}
Risky File Content: {"yes" if risky_content else "no"}

Threat Intel Freshness : {freshness}
VirusTotal Malicious   : {vt_malicious}
WebRisk Threat Types   : {wr_threats if wr_threats else "none"}

TLS Valid        : {tls_valid if tls_valid is not None else "not checked"}
MX Present       : {mx_present if mx_present is not None else "not checked"}
SPF Present      : {spf_present if spf_present is not None else "not checked"}
DMARC Present    : {dmarc_present if dmarc_present is not None else "not checked"}
Newly Registered : {"yes" if new_domain_hint else "no"}

=== INSTRUCTIONS ===
1. Explain in 2–4 sentences why the URL received this verdict, citing only the
   findings listed above. Do NOT mention any threat that is not listed.
2. If threat intel freshness is "mocked" or "degraded", note that live intelligence
   was unavailable and the result is based on structural analysis only.
3. Give exactly 2 or 3 practical safety recommendations relevant to this verdict.
4. Keep domain names, IP addresses, scores, and rule names exactly as shown above.

Return ONLY valid JSON in this exact structure:
{{
    "explanation": "...",
    "recommendations": ["...", "...", "..."]
}}
""".strip()

    return prompt


def _parse_valid_payload(raw_text: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None
    explanation     = parsed.get("explanation")
    recommendations = parsed.get("recommendations")
    if (
        not isinstance(explanation, str)
        or not explanation.strip()
        or not isinstance(recommendations, list)
        or not 2 <= len(recommendations) <= 4
        or not all(isinstance(item, str) and item.strip() for item in recommendations)
    ):
        return None
    return {
        "explanation":     explanation.strip(),
        "recommendations": [item.strip() for item in recommendations],
    }


# ---------------------------------------------------------------------------
# Public generate_explanation
# ---------------------------------------------------------------------------

def generate_explanation(score_result: dict[str, Any], language: str | None = None) -> dict[str, Any]:
    """
    Generate a natural-language explanation for a score_url() result.

    Args:
        score_result: The dict returned by score_url().
        language:     "en" | "te" | "hi". If provided, overrides the
                      `language` key already set in score_result, ensuring
                      that switching the sidebar language always produces
                      a fresh explanation in the correct language.
    """
    required_fields = ("verdict", "risk_score", "rule_hits", "intel_summary")

    if not isinstance(score_result, dict):
        return fallback_explanation({}, language=language)

    # Explicit kwarg takes priority; fall back to what score_result carries.
    if language:
        score_result = {**score_result, "language": language}

    if any(field not in score_result for field in required_fields):
        return fallback_explanation(score_result, language=score_result.get("language"))

    api_key = _get_api_key()
    if not api_key:
        return fallback_explanation(score_result, language=score_result.get("language"))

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

    return fallback_explanation(score_result, language=score_result.get("language"))
