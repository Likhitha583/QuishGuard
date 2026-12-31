"""
app.py
======
QuishGuard Streamlit entry-point.

Changes vs. original:
  - Language selector in sidebar (English / Telugu / Hindi)
  - use_dns_intel checkbox in sidebar
  - attach_explanation() injects language into result before calling generate_explanation()
  - analyze_url() passes use_dns_intel to score_url()
  - Needs Review verdict handled in display helpers
"""
from html import escape
from urllib.parse import urlsplit
import streamlit as st

try:
    from qr_scanner.decoder import decode_qr
except ImportError as exc:
    if exc.name == "qr_scanner.decoder":
        from decoder import decode_qr
    else:
        raise

try:
    from dashboard.ui import display_results, display_history
except ImportError as exc:
    if exc.name == "dashboard.ui":
        from ui import display_results, display_history
    else:
        raise

try:
    from detection.risk_scoring import score_url
    DETECTION_AVAILABLE = True
except ImportError:
    DETECTION_AVAILABLE = False

try:
    from ml_model.predict import predict_phishing as ml_predict_url
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False

try:
    from genai.explanation import generate_explanation
    GENAI_AVAILABLE = True
except ImportError:
    GENAI_AVAILABLE = False

try:
    from database.history import init_db, save_scan, get_recent_scans
    DB_AVAILABLE = True
except ImportError:
    DB_AVAILABLE = False


st.set_page_config(
    page_title="Quishing Detector",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


st.markdown(
    """
    <style>
    /* Compact QuishGuard application theme */
    :root {
        --qg-navy: #172B3A;
        --qg-muted: #647586;
        --qg-green: #176B55;
        --qg-border: #E1E7ED;
        --qg-bg: #F5F7F9;
    }

    .stApp {
        background: var(--qg-bg);
        color: var(--qg-navy);
    }

    [data-testid="stHeader"] {
        background: rgba(245, 247, 249, 0.96);
    }

    .block-container {
        max-width: 1080px;
        padding-top: 1.05rem;
        padding-bottom: 1.25rem;
        padding-left: 2rem;
        padding-right: 2rem;
    }

    h1, h2, h3, h4 {
        color: var(--qg-navy) !important;
        letter-spacing: -0.25px;
    }
    h1 { font-size: 1.8rem !important; }
    h2 { font-size: 1.35rem !important; }
    h3 { font-size: 1.08rem !important; }

    p, label, .stMarkdown {
        color: #34495A;
    }

    /* Tighten vertical rhythm without changing widget behavior */
    [data-testid="stVerticalBlock"] {
        gap: 0.62rem;
    }
    [data-testid="stHorizontalBlock"] {
        gap: 0.7rem;
    }
    [data-testid="stMarkdownContainer"] p {
        margin-bottom: 0.35rem;
    }
    hr {
        margin: 0.65rem 0 !important;
        border-color: var(--qg-border) !important;
    }

    /* Sidebar */
    [data-testid="stSidebar"] {
        background: #FFFFFF;
        border-right: 1px solid var(--qg-border);
    }
    [data-testid="stSidebar"] [data-testid="stSidebarContent"] {
        padding-top: 0.65rem;
    }
    [data-testid="stSidebar"] .block-container {
        padding-top: 0.7rem;
        padding-bottom: 0.8rem;
        padding-left: 1rem;
        padding-right: 1rem;
    }
    [data-testid="stSidebar"] [data-testid="stVerticalBlock"] {
        gap: 0.42rem;
    }
    [data-testid="stSidebar"] h2,
    [data-testid="stSidebar"] h3,
    [data-testid="stSidebar"] h4 {
        color: var(--qg-navy) !important;
        margin-bottom: 0.15rem !important;
    }
    [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p,
    [data-testid="stSidebar"] label,
    [data-testid="stSidebar"] .stCaption {
        font-size: 0.84rem;
        line-height: 1.35;
    }
    [data-testid="stSidebar"] [data-testid="stExpander"] {
        border: 1px solid var(--qg-border);
        border-radius: 8px;
        background: #FAFBFC;
    }
    [data-testid="stSidebar"] [data-testid="stExpander"] details summary {
        padding: 0.55rem 0.7rem;
    }

    /* Inputs */
    .stTextInput input,
    .stTextArea textarea,
    [data-baseweb="select"] > div {
        background: #FFFFFF !important;
        color: var(--qg-navy) !important;
        border: 1px solid #D5DEE6 !important;
        border-radius: 8px !important;
    }
    .stTextArea textarea {
        padding: 9px 11px !important;
    }
    .stTextInput input:focus,
    .stTextArea textarea:focus {
        border-color: var(--qg-green) !important;
        box-shadow: 0 0 0 1px var(--qg-green) !important;
    }
    [data-testid="stFileUploader"] {
        background: #FFFFFF;
        border: 1px dashed #B9C8D5;
        border-radius: 9px;
        padding: 8px;
    }
    [data-testid="stFileUploaderDropzone"] {
        background: #F9FBFD;
        border-radius: 8px;
    }

    /* Buttons: force readable text in normal, hover, focus and disabled states */
    .stButton > button,
    .stButton > button:visited {
        background: #176B55 !important;
        color: #FFFFFF !important;
        border: 1px solid #176B55 !important;
        border-radius: 8px !important;
        font-weight: 700 !important;
        min-height: 38px;
        padding: 0.42rem 0.9rem !important;
        opacity: 1 !important;
    }
    .stButton > button *,
    .stButton > button p,
    .stButton > button span,
    .stButton > button div {
        color: #FFFFFF !important;
        -webkit-text-fill-color: #FFFFFF !important;
        opacity: 1 !important;
        font-weight: 700 !important;
    }
    .stButton > button:hover {
        background: #105541 !important;
        border-color: #105541 !important;
        color: #FFFFFF !important;
    }
    .stButton > button:focus,
    .stButton > button:focus-visible {
        box-shadow: 0 0 0 2px #B8E2D3 !important;
        outline: none !important;
    }
    .stButton > button:disabled {
        background: #6D9588 !important;
        color: #FFFFFF !important;
        opacity: 0.9 !important;
    }

    /* Tabs and panels */
    .stTabs [data-baseweb="tab-list"] {
        gap: 5px;
        border-bottom: 1px solid var(--qg-border);
    }
    .stTabs [data-baseweb="tab"] {
        color: #526477 !important;
        background: transparent;
        padding: 8px 12px;
        font-size: 0.92rem;
    }
    .stTabs [aria-selected="true"] {
        color: var(--qg-green) !important;
        border-bottom: 2px solid var(--qg-green) !important;
    }
    [data-testid="stMetric"] {
        background: #FFFFFF;
        border: 1px solid var(--qg-border);
        border-radius: 9px;
        padding: 10px;
    }
    [data-testid="stExpander"] {
        background: #FFFFFF;
        border: 1px solid var(--qg-border);
        border-radius: 8px;
    }
    [data-testid="stAlert"] {
        border-radius: 8px;
        padding: 0.65rem 0.85rem;
    }
    .qg-footer {
        text-align: center;
        color: #8291A1;
        font-size: 0.78rem;
        padding: 12px 0 3px;
    }
    .qg-muted {
        color: #8291A1;
        font-size: 0.8rem;
    }

    @media (max-width: 700px) {
        .block-container {
            padding-top: 0.7rem;
            padding-left: 0.8rem;
            padding-right: 0.8rem;
        }
    }
    /* QR uploader styling */
[data-testid="stFileUploader"] {
    width: 100%;
    background: #FFFFFF !important;
    border: 1px dashed #AEBFCB !important;
    border-radius: 8px !important;
    padding: 8px !important;
    margin: 0 !important;
}

[data-testid="stFileUploaderDropzone"] {
    background: #F9FBFD !important;
    border-radius: 7px !important;
    border: none !important;
    min-height: 90px !important;
}

[data-testid="stFileUploaderDropzone"] p,
[data-testid="stFileUploaderDropzone"] span,
[data-testid="stFileUploader"] label,
[data-testid="stFileUploader"] small {
    color: #263746 !important;
    opacity: 1 !important;
}

[data-testid="stFileUploaderDropzone"] button {
    background: #176B55 !important;
    color: #FFFFFF !important;
    border: 1px solid #176B55 !important;
    border-radius: 7px !important;
}

[data-testid="stFileUploaderDropzone"] button * {
    color: #FFFFFF !important;
    -webkit-text-fill-color: #FFFFFF !important;
}
    </style>
    """,
    unsafe_allow_html=True,
)

if DB_AVAILABLE:
    try:
        init_db()
    except Exception:
        DB_AVAILABLE = False

if "scan_history" not in st.session_state:
    st.session_state.scan_history = []


def show_status_box(message: str, bg: str, border: str) -> None:
    st.markdown(
        f"""
        <div style="
            background-color:{bg};
            color:#000000;
            padding:18px;
            border-radius:10px;
            border:1px solid {border};
            margin:10px 0;
        ">
            {escape(str(message))}
        </div>
        """,
        unsafe_allow_html=True,
    )


def show_success(message: str) -> None:
    show_status_box(message, "#D9F5E3", "#A8DDBA")


def show_error(message: str) -> None:
    show_status_box(message, "#FFE0E0", "#F5B5B5")


def show_info(message: str) -> None:
    show_status_box(message, "#DFF3FF", "#9CCFE8")


def normalize_url_input(value: str):
    if not value or not value.strip():
        return None, "Please enter a URL."

    cleaned = value.strip()
    if any(char.isspace() for char in cleaned):
        return None, "URL must not contain spaces."

    if "://" not in cleaned:
        cleaned = "https://" + cleaned

    try:
        parsed = urlsplit(cleaned)
        if parsed.scheme.lower() not in ("http", "https"):
            return None, "Only HTTP and HTTPS URLs are supported."
        if not parsed.hostname:
            return None, "Please enter a valid URL."
        return cleaned, None
    except ValueError:
        return None, "Invalid URL format."


def identify_content(data: str) -> str:
    cleaned = data.strip()
    lowered = cleaned.lower()

    if lowered.startswith(("http://", "https://", "www.")):
        return "URL"
    if lowered.startswith("upi:"):
        return "UPI information"
    if lowered.startswith("wifi:"):
        return "Wi-Fi information"
    return "Plain text"


def get_ml_signal(url: str) -> dict:
    fallback = {"available": False, "prob_phishing": 0.0, "label": "unavailable"}
    if not ML_AVAILABLE:
        return fallback
    try:
        prediction = ml_predict_url(url)
        if isinstance(prediction, dict):
            raw_prob = prediction.get("prob_phishing", 0.0)
            prob = float(raw_prob) if raw_prob is not None else 0.0
            return {
                **prediction,
                "prob_phishing": prob,
                "available": bool(prediction.get("available", True)),
            }
        if isinstance(prediction, (int, float)):
            prob = float(prediction)
            return {
                "available": True,
                "prob_phishing": prob,
                "label": "phishing" if prob >= 0.5 else "benign",
            }
    except Exception:
        return {"available": False, "prob_phishing": 0.0, "label": "error"}
    return fallback


def attach_explanation(result: dict, language: str = "en") -> dict:
    # Inject language so generate_explanation can localize
    result["language"] = language

    if not GENAI_AVAILABLE:
        result.setdefault("explanation", "AI explanation module is not connected.")
        result.setdefault("recommendations", [])
        return result
    try:
        ai_output = generate_explanation(result, language=language)
        if isinstance(ai_output, dict):
            result["explanation"] = ai_output.get("explanation", "")
            result["recommendations"] = ai_output.get("recommendations", [])
        elif isinstance(ai_output, str):
            result["explanation"] = ai_output
            result["recommendations"] = []
    except Exception:
        result.setdefault("explanation", "Unable to generate AI explanation right now.")
        result.setdefault("recommendations", [])
    return result


def record_scan(url: str, result: dict) -> None:
    entry = {
        "URL": result.get("final_url") or url,
        "Verdict": result.get("verdict", "Unavailable"),
        "Risk Score": result.get("risk_score", "Unavailable"),
    }
    st.session_state.scan_history.insert(0, entry)

    if DB_AVAILABLE:
        try:
            save_scan(
                url=url,
                final_url=result.get("final_url") or url,
                status=result.get("status", "ok"),
                risk_score=result.get("risk_score", 0),
                verdict=result.get("verdict", "Unavailable"),
            )
        except Exception:
            pass


def analyze_url(
    url: str,
    use_live_intel: bool = False,
    follow_redirects: bool = False,
    use_dns_intel: bool = False,
    language: str = "en",
) -> None:
    if not DETECTION_AVAILABLE:
        show_error(
            "Detection module is not connected yet. "
            "Please connect Member 3's detection module."
        )
        return

    try:
        with st.spinner("Analyzing URL..."):
            ml_signal = get_ml_signal(url)
            result = score_url(
                url,
                ml_result=ml_signal,
                use_live_intel=use_live_intel,
                follow_redirects=follow_redirects,
                use_dns_intel=use_dns_intel,
            )

        if not isinstance(result, dict):
            show_error("Invalid result received from detection module.")
            return

        result = attach_explanation(result, language=language)
        st.session_state.last_result = result  # cache for language-change rerun
        show_success("URL analysis completed successfully!")
        display_results(result)
        record_scan(url, result)

    except Exception as error:
        show_error("Unable to analyze the URL.")
        st.caption(str(error))
# ---------------------------------------------------------------------------
# Page layout
# ---------------------------------------------------------------------------

# Centered QuishGuard brand header
st.markdown(
    """
    <div style="
        width: 100%;
        text-align: center;
        padding: 10px 0 14px;
        margin-bottom: 12px;
        border-bottom: 1px solid #E1E7ED;
    ">
        <h1 style="
            color: #172B3A !important;
            font-size: 29px;
            font-weight: 850;
            margin: 0;
            background: transparent;
        ">
            🛡️ QuishGuard
        </h1>
        <p style="
            color: #647586 !important;
            font-size: 12px;
            margin: 3px 0 0;
        ">
            A Cybersecurity &amp; Phishing Detection App
        </p>
    </div>
    """,
    unsafe_allow_html=True,
)
# Sidebar: advanced options
with st.sidebar:
    st.markdown("**🛡️ QuishGuard**")
    st.caption("Cybersecurity scanner")
    st.divider()

    st.markdown("**Scan settings**")
    st.sidebar.markdown(
    "<div style='margin-top: 6px;'></div>",
    unsafe_allow_html=True
)
    with st.expander("Advanced scan options", expanded=False):
        use_live_intel = st.checkbox(
            "Live threat intelligence",
            value=False,
            help="Use VirusTotal and Google Web Risk when enabled.",
        )

        if not use_live_intel:
            st.caption(
                "Live threat intelligence is disabled. "
                "Results rely on the other available detection signals."
            )

        follow_redirects = st.checkbox(
            "Trace HTTP redirects",
            value=False,
            help="Trace a URL through a maximum of five redirect hops.",
        )

        use_dns_intel = st.checkbox(
            "DNS and TLS checks",
            value=False,
            help="Check DNS records and TLS certificate information.",
        )

    st.divider()
    st.sidebar.markdown(
    "<div style='margin-bottom: 20px;'></div>",
    unsafe_allow_html=True
)
    st.markdown("**Explanation language**")
    st.sidebar.markdown(
    "<div style='margin-top: 6px;'></div>",
    unsafe_allow_html=True
)
    language_map = {
        "English": "en",
        "తెలుగు": "te",
        "हिन्दी": "hi",
    }

    lang_label = st.selectbox(
        "Choose language",
        list(language_map.keys()),
        index=0,
        label_visibility="collapsed",
    )

    selected_language = language_map[lang_label]

    st.divider()

    st.caption("QuishGuard analyses suspicious links. Always verify important websites independently.")

# Detect language changes and regenerate explanation for cached result.
if "last_language" not in st.session_state:
    st.session_state.last_language = selected_language

if st.session_state.last_language != selected_language:
    st.session_state.last_language = selected_language

    if "last_result" in st.session_state and st.session_state.last_result:
        cached = st.session_state.last_result
        cached = attach_explanation(cached, language=selected_language)
        st.session_state.last_result = cached
        st.rerun()

# Main scanner area
st.markdown(
    """
    <div style="
        text-align:center;
        color:#718096;
        font-size:14px;
        margin-bottom:12px;">
        Choose how you want to check a suspicious link.
    </div>
    """,
    unsafe_allow_html=True,
)

tab1, tab2 = st.tabs([
    "🔗  Check a URL",
    "📷  Scan a QR code",
])

# URL scanning tab
with tab1:
    st.markdown("**Website URL**")
    st.caption("Paste the complete URL you want QuishGuard to analyse.")

    entered_url = st.text_area(
        "Website URL",
        placeholder="Example: https://example.com",
        height=72,
        key="url_security_check",
        label_visibility="collapsed",
    )

    if st.button("Check link", key="analyze_url_button", width="stretch"):
        url, error = normalize_url_input(entered_url)

        if error:
            show_error(error)
        else:
            analyze_url(
                url,
                use_live_intel=use_live_intel,
                follow_redirects=follow_redirects,
                use_dns_intel=use_dns_intel,
                language=selected_language,
            )

    st.caption(
        "Do not open suspicious links just to test them. "
        "QuishGuard checks the submitted URL using its configured analysis."
    )

# QR scanning tab
# QR scanning tab
with tab2:
    st.markdown("**QR code image**")
    st.caption(
        "Upload a QR code image. QuishGuard will decode it "
        "and analyse any website link it contains."
    )

    uploaded_file = st.file_uploader(
        "Choose a QR code image",
        type=["png", "jpg", "jpeg"],
        help="Select a clear image containing one readable QR code.",
        label_visibility="collapsed",
        key="qr_code_upload",
    )

    if uploaded_file is not None:
        st.markdown(
            """
            <div style="
                text-align: center;
                color: #176B55;
                font-weight: 600;
                font-size: 13px;
                margin: 5px 0;
            ">
                QR image selected
            </div>
            """,
            unsafe_allow_html=True,
        )

        _, preview_col, _ = st.columns([1, 1.4, 1])

        with preview_col:
            st.image(
                uploaded_file,
                caption="QR code preview",
                width=180,
            )

    if st.button(
        "Decode & Check QR Code",
        key="scan_qr_button",
        width="stretch",
    ):
        if uploaded_file is None:
            show_error("Please upload a QR code image first.")
        else:
            extracted_data, error = decode_qr(uploaded_file)

            if error:
                show_error(error)

            elif not extracted_data:
                show_error("No readable content found.")

            else:
                show_success("QR code decoded successfully!")

                st.markdown("**Extracted content**")
                show_info(extracted_data)

                content_type = identify_content(extracted_data)
                st.caption(f"Content type: {content_type}")

                if content_type == "URL":
                    url, validation_error = normalize_url_input(
                        extracted_data
                    )

                    if validation_error:
                        show_error(validation_error)
                    else:
                        st.markdown("**URL extracted from QR code**")
                        show_info(url)

                        analyze_url(
                            url,
                            use_live_intel=use_live_intel,
                            follow_redirects=follow_redirects,
                            use_dns_intel=use_dns_intel,
                            language=selected_language,
                        )
                else:
                    show_info(
                        "This QR code does not contain a supported "
                        "website URL. It will not be opened."
                    )
# Scan history
st.divider()


db_history = None

if DB_AVAILABLE:
    try:
        db_history = get_recent_scans(limit=10)
    except Exception:
        db_history = None

display_history(db_history)

# Footer
st.markdown(
    """
    <div class="qg-footer">
        🛡️ QuishGuard · Stay safe. Scan smart.
    </div>
    """,
    unsafe_allow_html=True,
)