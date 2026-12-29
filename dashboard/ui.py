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

BOX_STYLE = """
background-color: #DFF3FF;
color: #000000;
padding: 18px;
border-radius: 10px;
border: 1px solid #9CCFE8;
margin-bottom: 12px;
overflow-wrap: anywhere;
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


def _defang_url(url: str) -> str:
    """Return a defanged version of the URL for safe display."""
    if not url or url in ("Unavailable",):
        return url
    # Replace scheme
    defanged = re.sub(r"^https://", "hxxps://", url)
    defanged = re.sub(r"^http://", "hxxp://", defanged)
    # Replace dots in the host (netloc) portion only
    try:
        parsed = urlsplit(url)
        host = parsed.hostname or ""
        if host:
            defanged_host = host.replace(".", "[.]")
            # Replace only the host part inside the defanged URL
            defanged = defanged.replace(host, defanged_host, 1)
    except Exception:
        pass
    return defanged


# ---------------------------------------------------------------------------
# Main result display
# ---------------------------------------------------------------------------

def display_results(result: dict) -> None:
    st.subheader("Detection Results")

    verdict   = result.get("verdict", "Unavailable")
    risk_score = result.get("risk_score", "Unavailable")
    final_url = result.get("final_url") or result.get("url") or "Unavailable"
    status    = str(result.get("status", "ok")).lower()

    # --- Verdict ---
    st.markdown("### Security Verdict")
    _render_box(f'<h3 style="color:#000000;margin:0;">{escape(str(verdict))}</h3>')

    # --- Risk Score ---
    st.markdown("### Risk Score")
    _render_box(f'<h2 style="color:#000000;margin:0;">{escape(str(risk_score))} / 100</h2>')

    # --- Analyzed URL (defanged) ---
    st.markdown("### Analyzed URL")
    _render_box(escape(_defang_url(str(final_url))))

    # --- Detected Security Issues ---
    st.markdown("### Detected Security Issues")
    rule_hits = result.get("rule_hits") or []
    block_reason = (
        result.get("block_reason")
        or result.get("reason")
        or result.get("error")
    )

    if rule_hits:
        for rule in rule_hits:
            _render_box(escape(str(rule)))
    elif status == "blocked" or bool(result.get("ssrf_blocked")):
        detail = block_reason or "Blocked by SSRF protection (private, loopback, or restricted host)."
        _render_box(f"<strong>SSRF / Security Block:</strong> {escape(str(detail))}")
    else:
        _render_box("No suspicious rules reported.")

    # --- Signal Breakdown expander ---
    if rule_hits and rule_hits != ["allowlisted"]:
        with st.expander("🔍 Signal Breakdown", expanded=False):
            for rule in rule_hits:
                weight = RULE_WEIGHTS.get(rule, 15)
                desc   = RULE_DESCRIPTIONS.get(rule, rule.replace("_", " ").capitalize())
                _render_box(
                    f'<b>{escape(str(rule))}</b> '
                    f'<span style="color:#555;">(weight {weight})</span>'
                    f' — {escape(desc)}'
                )

    # --- Redirect analysis ---
    redirect_analysis = result.get("redirect_analysis") or {}
    if redirect_analysis:
        with st.expander("🔗 Redirect Forensics", expanded=False):
            hops  = redirect_analysis.get("cross_domain_hops", 0)
            downgrade = redirect_analysis.get("scheme_downgrade", False)
            risky_ct  = redirect_analysis.get("risky_final_content", False)
            ct        = redirect_analysis.get("final_content_type", "")
            _render_box(
                f"<b>Cross-domain hops:</b> {escape(str(hops))}<br>"
                f"<b>Scheme downgrade:</b> {'⚠️ Yes' if downgrade else 'No'}<br>"
                f"<b>Risky final content:</b> {'⚠️ Yes' if risky_ct else 'No'}<br>"
                f"<b>Final Content-Type:</b> {escape(str(ct)) if ct else 'N/A'}"
            )

    # --- ML Signal ---
    ml_signal = result.get("ml_signal") or {}
    if ml_signal.get("available"):
        with st.expander("🤖 ML Model Signal", expanded=False):
            prob    = ml_signal.get("prob_phishing", "N/A")
            label   = ml_signal.get("label", "N/A")
            version = result.get("model_version") or ml_signal.get("model_version", "unknown")
            drift   = result.get("feature_drift_warning", False)
            _render_box(
                f"<b>Model:</b> {escape(str(version))}<br>"
                f"<b>Phishing Probability:</b> {escape(str(prob))}<br>"
                f"<b>Label:</b> {escape(str(label))}<br>"
                f"<b>Feature Drift Warning:</b> {'⚠️ Yes' if drift else 'No'}"
            )

    # --- AI Explanation ---
    st.markdown("### AI Explanation")
    explanation = (
        result.get("ai_explanation")
        or result.get("explanation")
        or "AI explanation is not available yet."
    )
    _render_box(escape(str(explanation)))

    # --- Safety Recommendations ---
    st.markdown("### Safety Recommendations")
    ai_recs = result.get("recommendations")
    if isinstance(ai_recs, list) and ai_recs:
        rec_text = " ".join(str(item) for item in ai_recs if item)
    elif verdict == "Safe":
        rec_text = (
            "No major threats were reported. "
            "Always verify the website before sharing personal information."
        )
    elif verdict == "Suspicious":
        rec_text = (
            "Be careful. Avoid entering passwords or financial "
            "information until the website is verified."
        )
    elif verdict == "Dangerous":
        rec_text = "Do not open this website or enter personal information."
    elif verdict == "Needs Review":
        rec_text = (
            "The result is inconclusive. Do not share sensitive information until "
            "the URL has been verified through a trusted source."
        )
    else:
        rec_text = (
            "The security result is unavailable. "
            "Do not visit the website until it has been checked."
        )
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
    st.subheader("Scan History")

    rows = _normalize_history_rows(history)
    if not rows:
        rows = _normalize_history_rows(st.session_state.get("scan_history", []))

    if not rows:
        _render_box("No scans performed yet.")
        return

    for index, scan in enumerate(rows, start=1):
        _render_box(
            f'<h4 style="color:#000000;margin:0 0 8px 0;">Scan {index}</h4>'
            f'<p style="color:#000000;margin:4px 0;"><b>URL:</b> '
            f'{escape(_defang_url(str(scan["URL"])))}</p>'
            f'<p style="color:#000000;margin:4px 0;"><b>Verdict:</b> '
            f'{escape(str(scan["Verdict"]))}</p>'
            f'<p style="color:#000000;margin:4px 0;"><b>Risk Score:</b> '
            f'{escape(str(scan["Risk Score"]))}</p>'
        )
