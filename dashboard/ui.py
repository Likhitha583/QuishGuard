from html import escape
import streamlit as st


BOX_STYLE = """
background-color: #DFF3FF;
color: #000000;
padding: 18px;
border-radius: 10px;
border: 1px solid #9CCFE8;
margin-bottom: 12px;
overflow-wrap: anywhere;
"""


def _render_box(content_html: str) -> None:
    st.markdown(
        f'<div style="{BOX_STYLE}">{content_html}</div>',
        unsafe_allow_html=True,
    )


def display_results(result: dict) -> None:
    st.subheader("Detection Results")

    verdict = result.get("verdict", "Unavailable")
    risk_score = result.get("risk_score", "Unavailable")
    final_url = result.get("final_url") or result.get("url") or "Unavailable"
    status = str(result.get("status", "ok")).lower()

    st.markdown("### Security Verdict")
    _render_box(f'<h3 style="color:#000000;margin:0;">{escape(str(verdict))}</h3>')

    st.markdown("### Risk Score")
    _render_box(f'<h2 style="color:#000000;margin:0;">{escape(str(risk_score))} / 100</h2>')

    st.markdown("### Analyzed URL")
    _render_box(escape(str(final_url)))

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

    st.markdown("### AI Explanation")
    explanation = (
        result.get("ai_explanation")
        or result.get("explanation")
        or "AI explanation is not available yet."
    )
    _render_box(escape(str(explanation)))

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
    else:
        rec_text = (
            "The security result is unavailable. "
            "Do not visit the website until it has been checked."
        )
    _render_box(escape(rec_text))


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
        score = row.get("Risk Score")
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
            f'<p style="color:#000000;margin:4px 0;"><b>URL:</b> {escape(str(scan["URL"]))}</p>'
            f'<p style="color:#000000;margin:4px 0;"><b>Verdict:</b> {escape(str(scan["Verdict"]))}</p>'
            f'<p style="color:#000000;margin:4px 0;"><b>Risk Score:</b> {escape(str(scan["Risk Score"]))}</p>'
        )