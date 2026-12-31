"""
dashboard/ui.py
===============
Streamlit display components for QuishGuard.

Public API (signatures unchanged):
    display_results(result: dict) -> None
    display_history(history=None)  -> None

New features:
    - Defanged URL display (hxxps://, [.] in domain)
    - Signal Breakdown collapsible expander
    - Needs Review verdict support
"""
from __future__ import annotations

import re
from html import escape
from urllib.parse import urlsplit

import streamlit as st

# Import rule weights + descriptions for the signal-breakdown panel.
# Wrapped in try/except so ui.py still works if the detection module is missing.
try:
    from detection.rule_engine import RULE_WEIGHTS
except ImportError:
    RULE_WEIGHTS: dict[str, int] = {}  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# Localized UI labels
# ---------------------------------------------------------------------------

_UI_LABELS: dict[str, dict[str, str]] = {
    "en": {
        "detection_results":      "Detection Results",
        "security_verdict":       "### Security Verdict",
        "risk_score":             "### Risk Score",
        "analyzed_url":           "### Analyzed URL",
        "security_issues":        "### Detected Security Issues",
        "ai_explanation":         "### AI Explanation",
        "safety_recommendations": "### Safety Recommendations",
        "scan_history":           "Scan History",
        "no_scans":               "No scans performed yet.",
        "scan_label":             "Scan",
        "url_label":              "URL",
        "verdict_label":          "Verdict",
        "score_label":            "Risk Score",
        "no_threats":             "No suspicious rules reported.",
        "safe_rec": (
            "No major threats were reported. "
            "Always verify the website before sharing personal information."
        ),
        "suspicious_rec": (
            "Be careful. Avoid entering passwords or financial "
            "information until the website is verified."
        ),
        "dangerous_rec": "Do not open this website or enter personal information.",
        "needs_review_rec": (
            "The result is inconclusive. Do not share sensitive information until "
            "the URL has been verified through a trusted source."
        ),
        "unavailable_rec": (
            "The security result is unavailable. "
            "Do not visit the website until it has been checked."
        ),
    },
    "te": {
        "detection_results":      "గుర్తింపు ఫలితాలు",
        "security_verdict":       "### భద్రతా తీర్పు",
        "risk_score":             "### రిస్క్ స్కోర్",
        "analyzed_url":           "### విశ్లేషించిన URL",
        "security_issues":        "### గుర్తించిన భద్రతా సమస్యలు",
        "ai_explanation":         "### AI వివరణ",
        "safety_recommendations": "### భద్రతా సిఫార్సులు",
        "scan_history":           "స్కాన్ చరిత్ర",
        "no_scans":               "ఇంకా స్కాన్‌లు నిర్వహించబడలేదు.",
        "scan_label":             "స్కాన్",
        "url_label":              "URL",
        "verdict_label":          "తీర్పు",
        "score_label":            "రిస్క్ స్కోర్",
        "no_threats":             "అనుమానాస్పద నియమాలేవీ నివేదించబడలేదు.",
        "safe_rec": (
            "ప్రధాన ముప్పులేవీ నివేదించబడలేదు. "
            "వ్యక్తిగత సమాచారాన్ని పంచుకునే ముందు వెబ్‌సైట్‌ని ధృవీకరించండి."
        ),
        "suspicious_rec": (
            "జాగ్రత్తగా ఉండండి. వెబ్‌సైట్ ధృవీకరించబడే వరకు "
            "పాస్‌వర్డ్లు లేదా ఆర్థిక సమాచారం నమోదు చేయకండి."
        ),
        "dangerous_rec": "ఈ వెబ్‌సైట్ తెరవకండి లేదా వ్యక్తిగత సమాచారం నమోదు చేయకండి.",
        "needs_review_rec": (
            "ఫలితం నిర్ణయాత్మకంగా లేదు. URL ధృవీకరించబడే వరకు "
            "సున్నితమైన సమాచారాన్ని పంచుకోకండి."
        ),
        "unavailable_rec": (
            "భద్రతా ఫలితం అందుబాటులో లేదు. "
            "తనిఖీ చేయబడే వరకు వెబ్‌సైట్ సందర్శించకండి."
        ),
    },
    "hi": {
        "detection_results":      "पहचान परिणाम",
        "security_verdict":       "### सुरक्षा निर्णय",
        "risk_score":             "### जोखिम स्कोर",
        "analyzed_url":           "### विश्लेषित URL",
        "security_issues":        "### पहचानी गई सुरक्षा समस्याएँ",
        "ai_explanation":         "### AI व्याख्या",
        "safety_recommendations": "### सुरक्षा सिफारिशें",
        "scan_history":           "स्कैन इतिहास",
        "no_scans":               "अभी तक कोई स्कैन नहीं किया गया।",
        "scan_label":             "स्कैन",
        "url_label":              "URL",
        "verdict_label":          "निर्णय",
        "score_label":            "जोखिम स्कोर",
        "no_threats":             "कोई संदिग्ध नियम रिपोर्ट नहीं किए गए।",
        "safe_rec": (
            "कोई बड़ा खतरा नहीं पाया गया। "
            "व्यक्तिगत जानकारी साझा करने से पहले वेबसाइट की पुष्टि करें।"
        ),
        "suspicious_rec": (
            "सावधान रहें। वेबसाइट की पुष्टि होने तक पासवर्ड या "
            "वित्तीय जानकारी दर्ज न करें।"
        ),
        "dangerous_rec": "इस वेबसाइट को न खोलें और व्यक्तिगत जानकारी दर्ज न करें।",
        "needs_review_rec": (
            "परिणाम अनिर्णायक है। URL की पुष्टि होने तक "
            "संवेदनशील जानकारी साझा न करें।"
        ),
        "unavailable_rec": (
            "सुरक्षा परिणाम उपलब्ध नहीं है। "
            "जाँच होने तक वेबसाइट न खोलें।"
        ),
    },
}


def _labels(language: str) -> dict[str, str]:
    """Return UI label dict for the given language code (default English)."""
    lang = str(language).lower() if language else "en"
    return _UI_LABELS.get(lang, _UI_LABELS["en"])

BOX_STYLE = """
background: #FFFFFF;
color: #263746;
padding: 10px 13px;
border-radius: 8px;
border: 1px solid #E2E8EF;
margin-bottom: 7px;
overflow-wrap: anywhere;
line-height: 1.45;
font-size: 0.92rem;
"""

# ---------------------------------------------------------------------------
# Plain-English descriptions for every rule name
# ---------------------------------------------------------------------------
RULE_DESCRIPTIONS: dict[str, str] = {
    "malformed_numeric_host":   "The host is a numeric address (octal, hex, or malformed dotted-decimal), which is never used by legitimate websites.",
    "numeric_host":             "The host uses a numeric representation instead of a registered domain name.",
    "missing_tld":              "The domain has no recognizable top-level domain, making it structurally invalid.",
    "unusual_tld":              "The domain uses a TLD commonly abused by phishing campaigns (.xyz, .tk, .top, etc.).",
    "ip_literal_host":          "The URL uses a bare IP address instead of a domain name, a common sign of phishing or malware hosting.",
    "userinfo_at_symbol":       "An '@' symbol in the netloc can be used to spoof the displayed domain and redirect victims.",
    "non_standard_port":        "The URL specifies an unusual port, which legitimate services rarely use.",
    "url_shortener":            "The URL passes through a known link-shortening service, hiding the real destination.",
    "punycode_domain":          "The domain uses Punycode (xn--) encoding, often used to impersonate well-known brands with look-alike characters.",
    "mixed_script_domain":      "The domain mixes characters from different Unicode scripts, a classic homograph attack technique.",
    "brand_lookalike":          "The domain closely resembles a well-known brand name, suggesting impersonation.",
    "excessive_subdomains":     "The URL has an unusually deep subdomain structure, sometimes used to confuse users about the real domain.",
    "lure_keywords":            "The URL path or query contains terms (login, verify, account, etc.) commonly used in phishing lures.",
    "risky_extension":          "The URL points to a file with a potentially dangerous extension (e.g. .exe, .msi, .bat, .ps1).",
    "double_extension":         "The filename has two extensions (e.g. invoice.pdf.exe), a common malware disguise technique.",
    "malware_lure_keyword":     "The URL contains keywords associated with malware distribution (crack, keygen, trojan, ransomware, etc.).",
    "credential_harvest_path":  "The URL path matches patterns used to harvest credentials (e.g. /login, /wp-login, /verify).",
    "open_redirect_param":      "A query parameter accepts an external URL as a redirect target, which can be exploited to redirect victims.",
    "high_entropy_token":       "A URL segment or parameter contains a high-entropy (possibly obfuscated) token, common in payload delivery.",
    "allowlisted":              "This domain is in the trusted allowlist — no penalty applied.",
    "denylisted":               "This domain is explicitly blocked on the denylist.",
    "scheme_downgrade":         "The redirect chain transitions from HTTPS to HTTP, exposing traffic to interception.",
    "risky_final_content":      "The final destination serves an executable or archive file.",
    "unusual_tld":              "The TLD is on the high-risk suffix list.",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _render_box(content_html: str) -> None:
    st.markdown(
        f'<div style="{BOX_STYLE}">{content_html}</div>',
        unsafe_allow_html=True,
    )


def _intel_badge(intel_summary: dict) -> None:
    """
    Render a one-line Threat Intel status badge so users always know
    whether live API checks backed the verdict.

    Status values emitted by score_url / check_url:
        "off"          – user left 'Use live Threat Intel APIs' unchecked
        "no_keys"      – live intel was enabled but VT_API_KEY / WEBRISK_API_KEY are blank
        "degraded"     – keys present but provider returned an error or rate-limit
        "rate_limited" – at least one provider is rate-limiting
        "ok"           – at least one provider responded successfully
        (freshness)    – "mocked" mirrors "off"; "clean"/"live_hit"/"cached" mirror "ok"
    """
    status    = str(intel_summary.get("status",    "off")).lower()
    freshness = str(intel_summary.get("freshness", "mocked")).lower()

    # Derive a simple 3-level classification.
    # "no_keys" must be checked before "degraded" because threat_intelligence.py
    # also sets freshness="no_keys" in that case — without this order the
    # degraded branch would never let the no_keys badge render.
    if status == "ok" or freshness in ("clean", "live_hit", "cached"):
        icon  = "🟢"
        label = "Threat Intel: Live"
        color = "#1a7a1a"
        tip   = "Live VirusTotal / WebRisk checks ran and confirmed the result."
    elif status == "no_keys" or freshness == "no_keys":
        icon  = "🟠"
        label = "Threat Intel: No API Keys"
        color = "#7a3a00"
        tip   = (
            "VT_API_KEY and WEBRISK_API_KEY are not set. "
            "Add them to .env to enable live threat lookups."
        )
    elif status in ("degraded", "rate_limited") or freshness == "degraded":
        icon  = "🟡"
        label = "Threat Intel: Degraded"
        color = "#7a5a00"
        tip   = (
            "Live threat intel was attempted but one or more providers failed "
            "or are rate-limiting. The verdict is based on structural analysis only."
        )
    else:
        # "off" / "mocked"
        icon  = "⚫"
        label = "Threat Intel: Off"
        color = "#444444"
        tip   = (
            "Live threat intelligence is disabled. "
            "Enable 'Use live Threat Intel APIs' in the sidebar for real-time checks. "
            "This result is based on structural URL analysis only and cannot confirm safety."
        )

    st.markdown(
        f'<div style="'
        f'background-color:#f8f8f8;'
        f'border:1px solid #ccc;'
        f'border-left:4px solid {color};'
        f'border-radius:6px;'
        f'padding:6px 10px;'
        f'margin-bottom:8px;'
        f'font-size:0.84em;'
        f'color:{color};'
        f'">'
        f'<b>{icon} {escape(label)}</b>'
        f'<span style="color:#555;font-weight:normal;"> — {escape(tip)}</span>'
        f'</div>',
        unsafe_allow_html=True,
    )



# ---------------------------------------------------------------------------
# Main result display
# ---------------------------------------------------------------------------

def display_results(result: dict) -> None:
    language = str(result.get("language", "en")).lower()
    lbl = _labels(language)

    verdict = str(result.get("verdict", "Unavailable"))
    risk_score = result.get("risk_score", "Unavailable")
    final_url = (
        result.get("final_url")
        or result.get("url")
        or "Unavailable"
    )
    status = str(result.get("status", "ok")).lower()

    # ---------- Result heading ----------
    st.markdown("### " + lbl["detection_results"])

    # ---------- Threat intelligence ----------
    intel_summary = result.get("intel_summary") or {}
    _intel_badge(intel_summary)

    # ---------- Verdict and score ----------
    verdict_colors = {
        "Safe": ("#E8F5EE", "#176B55"),
        "Suspicious": ("#FFF4DD", "#946200"),
        "Dangerous": ("#FDECEC", "#B42318"),
        "Needs Review": ("#EEF2FF", "#414FA3"),
    }

    bg, fg = verdict_colors.get(
        verdict,
        ("#F1F4F7", "#526477"),
    )

    col1, col2 = st.columns([1.4, 1])

    with col1:
        st.markdown(
            f"""
            <div style="
                background:{bg};
                border:1px solid {fg}33;
                border-radius:12px;
                padding:12px 14px;
                min-height:82px;">
                <div style="
                    color:{fg};
                    font-size:12px;
                    font-weight:700;
                    text-transform:uppercase;
                    letter-spacing:1px;">
                    Security verdict
                </div>
                <div style="
                    color:{fg};
                    font-size:23px;
                    font-weight:750;
                    margin-top:5px;">
                    {escape(verdict)}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        with col2:
            st.markdown(
            f"""
            <div style="
                background:#FFFFFF;
                border:1px solid #E7ECF2;
                border-radius:12px;
                padding:12px 14px;
                min-height:82px;">
                <div style="
                    color:#8291A1;
                    font-size:12px;
                    font-weight:700;
                    text-transform:uppercase;
                    letter-spacing:1px;">
                    Risk score
                </div>
                <div style="
                    color:#172B3A;
                    font-size:23px;
                    font-weight:750;
                    margin-top:5px;">
                    {escape(str(risk_score))}
                    <span style="font-size:15px;color:#8291A1;"> / 100</span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    # ---------- Analyzed URL ----------
    st.markdown("**Analyzed URL**")
    #_render_box(escape(_defang_url(str(final_url))))

    # ---------- Security issues ----------
    st.markdown("**Detected security signals**")

    rule_hits = result.get("rule_hits") or []

    block_reason = (
        result.get("block_reason")
        or result.get("reason")
        or result.get("error")
    )

    if rule_hits:
        for rule in rule_hits:
            description = RULE_DESCRIPTIONS.get(
                rule,
                str(rule).replace("_", " ").capitalize(),
            )

            st.markdown(
                f"""
                <div style="
                    background:#FFFFFF;
                    border:1px solid #E7ECF2;
                    border-radius:9px;
                    padding:12px 15px;
                    margin-bottom:8px;">
                    <div style="
                        font-weight:650;
                        color:#263746;">
                        {escape(str(rule).replace("_", " ").title())}
                    </div>
                    <div style="
                        color:#718096;
                        font-size:13px;
                        margin-top:4px;">
                        {escape(description)}
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    elif status == "blocked" or bool(result.get("ssrf_blocked")):
        detail = (
            block_reason
            or "Blocked by SSRF protection."
        )
        _render_box(
            "<strong>Security block:</strong> "
            + escape(str(detail))
        )

    else:
        _render_box(lbl["no_threats"])

    # ---------- Detailed technical information ----------
    with st.expander("Technical analysis details", expanded=False):

        if rule_hits and rule_hits != ["allowlisted"]:
            st.markdown("**Signal breakdown**")

            for rule in rule_hits:
                weight = RULE_WEIGHTS.get(rule, 15)
                description = RULE_DESCRIPTIONS.get(
                    rule,
                    str(rule).replace("_", " ").capitalize(),
                )

                st.markdown(
                    f"- **{escape(str(rule))}** "
                    f"(weight: {weight}) — {escape(description)}"
                )

        redirect_analysis = result.get("redirect_analysis") or {}

        if redirect_analysis:
            st.markdown("---")
            st.markdown("**Redirect analysis**")

            st.write(
                "Cross-domain hops:",
                redirect_analysis.get("cross_domain_hops", 0),
            )
            st.write(
                "HTTPS downgrade:",
                "Yes" if redirect_analysis.get("scheme_downgrade") else "No",
            )
            st.write(
                "Risky final content:",
                "Yes" if redirect_analysis.get("risky_final_content") else "No",
            )
            st.write(
                "Final content type:",
                redirect_analysis.get("final_content_type") or "N/A",
            )

        ml_signal = result.get("ml_signal") or {}

        if ml_signal.get("available"):
            st.markdown("---")
            st.markdown("**Machine learning signal**")

            st.write(
                "Model:",
                result.get("model_version")
                or ml_signal.get("model_version", "Unknown"),
            )
            st.write(
                "Phishing probability:",
                ml_signal.get("prob_phishing", "N/A"),
            )
            st.write("Model label:", ml_signal.get("label", "N/A"))
            st.write(
                "Feature drift warning:",
                "Yes" if result.get("feature_drift_warning") else "No",
            )

    # ---------- AI explanation ----------
    st.markdown( lbl["ai_explanation"])

    explanation = (
        result.get("ai_explanation")
        or result.get("explanation")
        or "AI explanation is not available yet."
    )

    _render_box(escape(str(explanation)))

    # ---------- Recommendations ----------
    st.markdown(lbl["safety_recommendations"])

    ai_recs = result.get("recommendations")

    if isinstance(ai_recs, list) and ai_recs:
        for item in ai_recs:
            if item:
                st.markdown(
                    f"""
                    <div style="
                        background:#FFFFFF;
                        border:1px solid #E7ECF2;
                        border-radius:9px;
                        padding:12px 15px;
                        margin-bottom:8px;
                        color:#263746;">
                        <span style="color:#176B55;font-weight:700;">✓</span>
                        &nbsp;{escape(str(item))}
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    else:
        if verdict == "Safe":
            rec_text = lbl["safe_rec"]
        elif verdict == "Suspicious":
            rec_text = lbl["suspicious_rec"]
        elif verdict == "Dangerous":
            rec_text = lbl["dangerous_rec"]
        elif verdict == "Needs Review":
            rec_text = lbl["needs_review_rec"]
        else:
            rec_text = lbl["unavailable_rec"]

        _render_box(escape(rec_text))

# ---------------------------------------------------------------------------
# History normalization & display
# ---------------------------------------------------------------------------

def _normalize_history_rows(history) -> list[dict]:
    if not history:
        return []
    if hasattr(history, "to_dict"):
        records = history.to_dict(orient="records")
    elif isinstance(history, list):
        records = history
    else:
        return []

    normalized = []
    for row in records:
        if not isinstance(row, dict):
            continue
        url = (
            row.get("URL")
            or row.get("final_url")
            or row.get("url")
            or "Unavailable"
        )
        verdict = row.get("Verdict") or row.get("verdict") or "Unavailable"
        score   = row.get("Risk Score")
        if score is None:
            score = row.get("risk_score", "Unavailable")
        normalized.append({"URL": url, "Verdict": verdict, "Risk Score": score})
    return normalized


def display_history(history=None) -> None:
    language = str(
        st.session_state.get("last_language", "en")
    ).lower()

    lbl = _labels(language)

    st.subheader(lbl["scan_history"])

    rows = _normalize_history_rows(history)

    if not rows:
        rows = _normalize_history_rows(
            st.session_state.get("scan_history", [])
        )

    if not rows:
        st.info(lbl["no_scans"])
        return

    display_rows = []

    for index, scan in enumerate(rows, start=1):
        display_rows.append({
            lbl["scan_label"]: index,
            lbl["url_label"]: scan["URL"],
            lbl["verdict_label"]: str(scan["Verdict"]),
            lbl["score_label"]: str(scan["Risk Score"]),
        })

    st.dataframe(
        display_rows,
        use_container_width=True,
        hide_index=True,
    )