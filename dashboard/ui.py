import streamlit as st
from html import escape


# Light blue box design
BOX_STYLE = """
background-color: #DFF3FF;
color: #000000;
padding: 18px;
border-radius: 10px;
border: 1px solid #9CCFE8;
margin-bottom: 12px;
overflow-wrap: anywhere;
"""


def display_results(result):

    st.subheader("Detection Results")

    verdict = result.get("verdict", "Unavailable")

    risk_score = result.get("risk_score", "Unavailable")

    final_url = result.get("final_url", "Unavailable")

    # Security verdict
    st.markdown("### Security Verdict")

    st.markdown(
        f"""
        <div style="{BOX_STYLE}">
            <h3 style="color:#000000;">
                {escape(str(verdict))}
            </h3>
        </div>
        """,
        unsafe_allow_html=True
    )

    # Risk score
    st.markdown("### Risk Score")

    st.markdown(
        f"""
        <div style="{BOX_STYLE}">
            <h2 style="color:#000000;">
                {escape(str(risk_score))} / 100
            </h2>
        </div>
        """,
        unsafe_allow_html=True
    )

    # Final URL
    st.markdown("### Analyzed URL")

    st.markdown(
        f"""
        <div style="{BOX_STYLE}">
            {escape(str(final_url))}
        </div>
        """,
        unsafe_allow_html=True
    )

    # Rule hits
    st.markdown("### Detected Security Issues")

    rule_hits = result.get("rule_hits", [])

    if rule_hits:

        for rule in rule_hits:

            st.markdown(
                f"""
                <div style="{BOX_STYLE}">
                    {escape(str(rule))}
                </div>
                """,
                unsafe_allow_html=True
            )

    else:

        st.markdown(
            f"""
            <div style="{BOX_STYLE}">
                No suspicious rules reported.
            </div>
            """,
            unsafe_allow_html=True
        )

    # AI explanation
    st.markdown("### AI Explanation")

    explanation = (
        result.get("ai_explanation")
        or result.get("explanation")
        or "AI explanation is not available yet."
    )

    st.markdown(
        f"""
        <div style="{BOX_STYLE}">
            {escape(str(explanation))}
        </div>
        """,
        unsafe_allow_html=True
    )

    # Recommendations
    st.markdown("### Safety Recommendations")

    if verdict == "Safe":

        recommendation = (
            "No major threats were reported. "
            "Always verify the website before sharing personal information."
        )

    elif verdict == "Suspicious":

        recommendation = (
            "Be careful. Avoid entering passwords or financial "
            "information until the website is verified."
        )

    elif verdict == "Dangerous":

        recommendation = (
            "Do not open this website or enter personal information."
        )

    else:

        recommendation = (
            "The security result is unavailable. "
            "Do not visit the website until it has been checked."
        )

    st.markdown(
        f"""
        <div style="{BOX_STYLE}">
            {escape(recommendation)}
        </div>
        """,
        unsafe_allow_html=True
    )


# Scan history
def display_history():

    st.subheader("Scan History")

    history = st.session_state.get("scan_history", [])

    if not history:

        st.markdown(
            f"""
            <div style="{BOX_STYLE}">
                No scans performed yet.
            </div>
            """,
            unsafe_allow_html=True
        )

    else:

        for index, scan in enumerate(history, start=1):

            st.markdown(
                f"""
                <div style="{BOX_STYLE}">

                    <h4 style="color:#000000;">
                        Scan {index}
                    </h4>

                    <p style="color:#000000;">
                        <b>URL:</b>
                        {escape(str(scan.get("URL", "Unavailable")))}
                    </p>

                    <p style="color:#000000;">
                        <b>Verdict:</b>
                        {escape(str(scan.get("Verdict", "Unavailable")))}
                    </p>

                    <p style="color:#000000;">
                        <b>Risk Score:</b>
                        {escape(str(scan.get("Risk Score", "Unavailable")))}
                    </p>

                </div>
                """,
                unsafe_allow_html=True
            )