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
    .stApp {
        background-color: #F0F8FF !important;
        color: #183B56 !important;
    }
    h1, h2, h3, h4 {
        color: #183B56 !important;
    }
    p, label {
        color: #183B56 !important;
    }
    .stTextInput input,
    .stTextArea textarea {
        background-color: #FFFFFF !important;
        color: #000000 !important;
        border: 1px solid #9CCFE8 !important;
        border-radius: 10px !important;
    }
    [data-testid="stFileUploader"] {
        background-color: #DFF3FF !important;
        border: 2px dashed #78BDE3 !important;
        border-radius: 12px !important;
        padding: 15px !important;
    }
    [data-testid="stFileUploaderDropzone"] {
        background-color: #EFF9FF !important;
    }
    [data-testid="stFileUploader"] * {
        color: #183B56 !important;
    }
    .stButton button {
        background-color: #4A9CCB !important;
        color: white !important;
        border-radius: 10px !important;
        border: none !important;
        font-weight: bold !important;
    }
    .stButton button:hover {
        background-color: #287DAE !important;
    }
    .stTabs [data-baseweb="tab"] {
        background-color: #DFF3FF !important;
        color: #183B56 !important;
    }
    .stTabs [aria-selected="true"] {
        background-color: #B9E1F5 !important;
    }
    [data-testid="stAlert"] {
        background-color: #DFF3FF !important;
        color: #000000 !important;
    }
    [data-testid="stAlert"] p,
    [data-testid="stAlert"] span {
        color: #000000 !important;
    }
    [data-testid="stCode"],
    .stCode,
    pre {
        background-color: #E1F2FC !important;
        color: #000000 !important;
        border-radius: 10px !important;
    }
    [data-testid="stMetric"] {
        background-color: #DFF3FF !important;
        border: 1px solid #9CCFE8 !important;
        border-radius: 12px !important;
        padding: 15px !important;
    }
    [data-testid="stMetricLabel"],
    [data-testid="stMetricValue"] {
        color: #183B56 !important;
    }
    [data-testid="stExpander"] {
        background-color: #DFF3FF !important;
        border: 1px solid #9CCFE8 !important;
    }
    .footer {
        color: #287DAE !important;
        text-align: center;
        font-weight: bold;
    }
    hr {
        border-color: #9CCFE8 !important;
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

st.markdown(
    """
    <h1 style="text-align:center;color:#183B56;">
        🛡️ Quishing Detector
    </h1>
    <p style="text-align:center;color:#287DAE;">
        Detect QR-based phishing threats before visiting websites.
    </p>
    """,
    unsafe_allow_html=True,
)

st.divider()

with st.sidebar:
    st.subheader("Scan Options")
    use_live_intel   = st.checkbox("Use live Threat Intel APIs", value=False)
    if not use_live_intel:
        st.caption(
            "⚫ Threat intel is off. Results rely on structural analysis only "
            "and cannot confirm a URL is safe. Add VT_API_KEY / WEBRISK_API_KEY "
            "to .env and enable this checkbox for live checks."
        )
    follow_redirects = st.checkbox("Trace HTTP redirects (max 5 hops)", value=False)
    use_dns_intel    = st.checkbox("DNS & TLS Certificate Check", value=False)
    st.divider()
    st.subheader("Explanation Language")
    language_map   = {"English": "en", "Telugu": "te", "Hindi": "hi"}
    lang_label     = st.selectbox("Language", list(language_map.keys()), label_visibility="collapsed")
    selected_language = language_map[lang_label]

# Detect language change: if a scan result is already cached, rerun to
# regenerate the explanation in the newly selected language.
if "last_language" not in st.session_state:
    st.session_state.last_language = selected_language

if st.session_state.last_language != selected_language:
    st.session_state.last_language = selected_language
    # Only rerun if there is a cached result to re-explain
    if "last_result" in st.session_state and st.session_state.last_result:
        cached = st.session_state.last_result
        cached = attach_explanation(cached, language=selected_language)
        st.session_state.last_result = cached
        st.rerun()

st.subheader("Choose Your Input Method")

tab1, tab2 = st.tabs([
    "📷 Upload QR Code",
    "🔗 Enter URL",
])

with tab1:
    st.subheader("Upload QR Code")
    uploaded_file = st.file_uploader(
        "Choose a QR code image",
        type=["png", "jpg", "jpeg"],
    )

    if uploaded_file is not None:
        st.image(uploaded_file, caption="Uploaded QR Code", width=250)

        if st.button("Scan QR Code"):
            extracted_data, error = decode_qr(uploaded_file)

            if error:
                show_error(error)
            elif not extracted_data:
                show_error("No readable content found.")
            else:
                show_success("QR code decoded successfully!")
                st.subheader("Extracted Content")
                show_info(extracted_data)

                content_type = identify_content(extracted_data)
                st.write("Content Type:", content_type)

                if content_type == "URL":
                    url, validation_error = normalize_url_input(extracted_data)
                    if validation_error:
                        show_error(validation_error)
                    else:
                        st.subheader("URL Ready for Analysis")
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

with tab2:
    st.subheader("Enter Website URL")
    entered_url = st.text_area(
        "Paste the website URL here",
        placeholder="Type or paste a URL here...",
        height=70,
        key="url_security_check",
    )

    if st.button("Analyze URL"):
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

st.divider()

db_history = None
if DB_AVAILABLE:
    try:
        db_history = get_recent_scans(limit=10)
    except Exception:
        db_history = None

display_history(db_history)

st.divider()

st.markdown(
    """
    <div class="footer">
        🛡️ Quishing Detector | Stay Safe. Scan Smart.
    </div>
    """,
    unsafe_allow_html=True,
)
