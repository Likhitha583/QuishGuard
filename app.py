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
import hashlib
import streamlit as st
from translations import t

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
    /* Polished QuishGuard application theme */
    :root {
        --qg-navy: #172B3A;
        --qg-muted: #5E7082;
        --qg-green: #176B55;
        --qg-green-hover: #105541;
        --qg-border: #DCE3EA;
        --qg-bg: #F4F6F9;
        --qg-surface: #FFFFFF;
    }

    .stApp {
        background: var(--qg-bg);
        color: var(--qg-navy);
    }

    [data-testid="stHeader"] {
        background: rgba(244, 246, 249, 0.96);
        border-bottom: 1px solid rgba(220, 227, 234, 0.7);
    }

    .block-container {
        max-width: 1140px;
        padding-top: 1rem;
        padding-bottom: 1.6rem;
        padding-left: 2rem;
        padding-right: 2rem;
    }

    h1, h2, h3, h4 {
        color: var(--qg-navy) !important;
        letter-spacing: -0.25px;
    }
    h1 { font-size: 1.85rem !important; }
    h2 { font-size: 1.35rem !important; }
    h3 { font-size: 1.14rem !important; font-weight: 700 !important; margin-top: 0.45rem !important; }

    p, label, .stMarkdown {
        color: #324657;
    }

    [data-testid="stVerticalBlock"] {
        gap: 0.75rem;
    }
    [data-testid="stHorizontalBlock"] {
        gap: 1rem;
    }
    [data-testid="stMarkdownContainer"] p {
        margin-bottom: 0.35rem;
    }
    hr {
        margin: 1rem 0 !important;
        border-color: var(--qg-border) !important;
    }

    /* Sidebar */
    [data-testid="stSidebar"] {
        background: var(--qg-surface);
        border-right: 1px solid var(--qg-border);
        min-width: 300px;
    }
    [data-testid="stSidebar"] [data-testid="stSidebarContent"] {
        padding-top: 0.5rem;
    }
    [data-testid="stSidebar"] .block-container {
        padding-top: 0.75rem;
        padding-bottom: 1rem;
        padding-left: 0.95rem;
        padding-right: 0.95rem;
    }
    [data-testid="stSidebar"] [data-testid="stVerticalBlock"] {
        gap: 0.45rem;
    }
    [data-testid="stSidebar"] [data-testid="stExpander"] {
        border: 1px solid var(--qg-border);
        border-radius: 10px;
        background: #FAFBFD;
        overflow: hidden;
    }
    [data-testid="stSidebar"] [data-testid="stExpander"] details summary {
        padding: 0.65rem 0.78rem;
        align-items: center;
        column-gap: 0.65rem;
    }
    [data-testid="stSidebar"] [data-testid="stExpander"] summary span {
        min-width: 0;
        white-space: normal;
        font-weight: 600;
    }
    [data-testid="stSidebar"] [data-testid="stSelectbox"] {
        margin-top: 0.3rem;
    }

    /* Classic checkboxes: [box]  [label]  [?] */
    [data-testid="stSidebar"] [data-testid="stCheckbox"] {
        width: 100% !important;
        min-width: 0;
        padding: 0.25rem 0.2rem;
        border-radius: 6px;
    }
    [data-testid="stSidebar"] [data-testid="stCheckbox"]:hover {
        background: #F1F5F9;
    }
    [data-testid="stSidebar"] [data-testid="stElementContainer"][class*="st-key-advanced_"],
    [data-testid="stSidebar"] [data-testid="stElementContainer"][class*="st-key-live_threat_intel"] {
        width: 100% !important;
        min-width: 0;
    }
    [data-testid="stSidebar"] [data-testid="stCheckbox"] > label,
    [data-testid="stSidebar"] [data-testid="stCheckbox"] label[data-baseweb="checkbox"] {
        display: flex !important;
        flex-direction: row !important;
        align-items: center !important;
        justify-content: flex-start !important;
        column-gap: 10px !important;
        width: 100% !important;
        min-height: 28px;
        padding-right: 0 !important;
        position: relative !important;
    }
    [data-testid="stSidebar"] [data-testid="stCheckbox"] label > span:first-child,
    [data-testid="stSidebar"] [data-testid="stCheckbox"] [data-baseweb="checkbox"] > span:first-child {
        width: 16px !important;
        height: 16px !important;
        min-width: 16px !important;
        min-height: 16px !important;
        max-width: 16px !important;
        max-height: 16px !important;
        flex: 0 0 16px !important;
        aspect-ratio: 1 / 1;
        position: relative !important;
        top: 0 !important;
        transform: none !important;
        border-radius: 4px !important;
        background-color: var(--qg-green) !important;
        border-color: var(--qg-green) !important;
        display: inline-flex !important;
        align-items: center !important;
        justify-content: center !important;
    }
    [data-testid="stSidebar"] [data-testid="stCheckbox"] label:has(input:not(:checked)) > span:first-child {
        background-color: #FFFFFF !important;
        border: 1.5px solid #94A3B8 !important;
    }
    [data-testid="stSidebar"] [data-testid="stCheckbox"] [data-testid="stWidgetLabel"] {
        display: inline-flex !important;
        align-items: center !important;
        flex-wrap: wrap !important;
        gap: 6px !important;
        flex: 1 1 auto !important;
        min-width: 0;
    }
    [data-testid="stSidebar"] [data-testid="stCheckbox"] [data-testid="stWidgetLabel"] > label,
    [data-testid="stSidebar"] [data-testid="stCheckbox"] [data-testid="stWidgetLabel"] p {
        position: static !important;
        white-space: normal !important;
        word-break: normal !important;
        overflow-wrap: break-word !important;
        font-size: 0.85rem !important;
        line-height: 1.32 !important;
        margin: 0 !important;
        color: #1E293B !important;
    }
    [data-testid="stSidebar"] [data-testid="stCheckbox"] [data-testid="stTooltipIcon"] {
        position: static !important;
        top: 50%;
        right: auto !important;
        transform: translateY(-50%);
        display: inline-flex !important;
        align-items: center !important;
        margin-left: 6px !important;
        flex: 0 0 auto !important;
        opacity: 0.78;
    }

    /* Inputs */
    .stTextInput input,
    .stTextArea textarea,
    [data-baseweb="select"] > div {
        background: var(--qg-surface) !important;
        color: var(--qg-navy) !important;
        border: 1px solid #CFD9E3 !important;
        border-radius: 9px !important;
    }
    .stTextArea textarea {
        padding: 10px 12px !important;
        line-height: 1.45;
    }
    .stTextInput input:focus,
    .stTextArea textarea:focus {
        border-color: var(--qg-green) !important;
        box-shadow: 0 0 0 2px rgba(23, 107, 85, 0.14) !important;
    }

    /* QR uploader styling + aligned Upload button */
    [data-testid="stFileUploader"] {
        width: 100%;
        background: var(--qg-surface) !important;
        border: 1.5px dashed #AFC0CE !important;
        border-radius: 10px !important;
        padding: 10px !important;
        margin: 0 !important;
    }
    [data-testid="stFileUploaderDropzone"] {
        background: #F8FAFC !important;
        border-radius: 8px !important;
        border: none !important;
        min-height: 86px !important;
        padding: 14px 18px !important;
        display: flex !important;
        flex-direction: row !important;
        align-items: center !important;
        justify-content: flex-start !important;
        gap: 16px !important;
    }
    [data-testid="stFileUploaderDropzone"] > div:first-child {
        flex: 0 0 auto !important;
        margin: 0 !important;
    }
    [data-testid="stFileUploaderDropzone"] > div:last-child,
    [data-testid="stFileUploaderDropzone"] [data-testid="stFileUploaderDropzoneInstructions"] {
        display: flex !important;
        flex-direction: column !important;
        justify-content: center !important;
        align-items: flex-start !important;
        gap: 2px !important;
        text-align: left !important;
        margin: 0 !important;
    }
    [data-testid="stFileUploaderDropzone"] p,
    [data-testid="stFileUploaderDropzone"] span,
    [data-testid="stFileUploader"] label,
    [data-testid="stFileUploader"] small {
        color: #263746 !important;
        opacity: 1 !important;
        margin: 0 !important;
    }
    [data-testid="stFileUploaderDropzone"] button {
        background: var(--qg-green) !important;
        color: #FFFFFF !important;
        border: 1px solid var(--qg-green) !important;
        border-radius: 8px !important;
        font-weight: 600 !important;
        padding: 0.45rem 1rem !important;
        min-height: 38px !important;
        white-space: nowrap !important;
    }
    [data-testid="stFileUploaderDropzone"] button * {
        color: #FFFFFF !important;
        -webkit-text-fill-color: #FFFFFF !important;
    }

    /* Buttons */
    .stButton > button,
    .stButton > button:visited {
        background: var(--qg-green) !important;
        color: #FFFFFF !important;
        border: 1px solid var(--qg-green) !important;
        border-radius: 9px !important;
        font-weight: 700 !important;
        min-height: 42px;
        padding: 0.5rem 1rem !important;
        opacity: 1 !important;
        box-shadow: 0 1px 2px rgba(23, 43, 58, 0.08);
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
        background: var(--qg-green-hover) !important;
        border-color: var(--qg-green-hover) !important;
        color: #FFFFFF !important;
    }
    .stButton > button:focus,
    .stButton > button:focus-visible {
        box-shadow: 0 0 0 3px rgba(23, 107, 85, 0.24) !important;
        outline: none !important;
    }
    .stButton > button:disabled {
        background: #8AA89E !important;
        border-color: #8AA89E !important;
        color: #FFFFFF !important;
        opacity: 0.92 !important;
        box-shadow: none;
    }

    /* Tabs and panels */
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
        border-bottom: 1px solid var(--qg-border);
        margin-bottom: 0.35rem;
    }
    .stTabs [data-baseweb="tab"] {
        color: #526477 !important;
        background: transparent;
        padding: 9px 16px;
        font-size: 0.94rem;
        font-weight: 600;
        border-radius: 8px 8px 0 0;
    }
    .stTabs [aria-selected="true"] {
        color: var(--qg-green) !important;
        border-bottom: 2.5px solid var(--qg-green) !important;
    }
    [data-testid="stMetric"] {
        background: var(--qg-surface);
        border: 1px solid var(--qg-border);
        border-radius: 10px;
        padding: 12px;
    }
    [data-testid="stExpander"] {
        background: var(--qg-surface);
        border: 1px solid var(--qg-border);
        border-radius: 9px;
    }
    [data-testid="stAlert"] {
        border-radius: 9px;
        padding: 0.7rem 0.95rem;
    }
    [data-testid="stDataFrame"] {
        border: 1px solid var(--qg-border);
        border-radius: 10px;
        overflow: hidden;
        background: var(--qg-surface);
    }

    .qg-brand-card {
        width: 100%;
        text-align: center;
        background: var(--qg-surface);
        border: 1px solid var(--qg-border);
        border-radius: 14px;
        padding: 16px 20px 14px;
        margin-bottom: 12px;
        box-shadow: 0 2px 8px rgba(23, 43, 58, 0.04);
    }
    .qg-footer {
        text-align: center;
        color: #7A8A9A;
        font-size: 0.8rem;
        padding: 14px 0 4px;
    }
    .qg-muted {
        color: #7A8A9A;
        font-size: 0.82rem;
    }

    /* Detection Results: clear cell/column/card spacing */
    .st-key-qg-advanced-results {
        margin-top: 0.65rem;
        margin-bottom: 0.85rem;
    }
    .st-key-qg-advanced-results [data-testid="stHorizontalBlock"] {
        align-items: stretch;
        gap: 1.05rem !important;
    }
    .st-key-qg-advanced-results [data-testid="column"] {
        min-width: 0 !important;
    }
    .st-key-qg-advanced-results [data-testid="stVerticalBlockBorderWrapper"] {
        border-radius: 12px;
        border-color: var(--qg-border);
        background: var(--qg-surface);
        box-shadow: 0 2px 8px rgba(23, 43, 58, 0.05);
        padding: 0.85rem 0.9rem !important;
        height: 100%;
    }
    .st-key-qg-advanced-results [data-testid="stVerticalBlockBorderWrapper"] > div > [data-testid="stVerticalBlock"] {
        gap: 0.7rem !important;
    }
    .st-key-qg-advanced-results h4 {
        min-height: 2.7rem;
        line-height: 1.25;
        font-size: 0.96rem !important;
        margin-bottom: 0.25rem !important;
    }
    .st-key-qg-advanced-results [data-testid="stExpander"] {
        margin-top: 0.55rem !important;
        border-radius: 9px;
    }
    .st-key-qg-advanced-results [data-testid="stExpanderDetails"] > [data-testid="stVerticalBlock"] {
        gap: 0.5rem !important;
        padding-top: 0.35rem;
    }
    .st-key-qg-advanced-results,
    .st-key-qg-advanced-results [data-testid="stMarkdownContainer"],
    .st-key-qg-advanced-results [data-testid="stExpander"] {
        min-width: 0;
        max-width: 100%;
        white-space: normal;
        word-break: normal;
        overflow-wrap: break-word;
    }
    .st-key-qg-advanced-results [data-testid="stMarkdownContainer"] p {
        white-space: normal;
        word-break: normal;
        overflow-wrap: break-word;
    }
    .st-key-qg-advanced-results code {
        white-space: pre-wrap;
        word-break: normal;
        overflow-wrap: anywhere;
    }

    @media (max-width: 700px) {
        .block-container {
            padding-top: 0.7rem;
            padding-left: 0.85rem;
            padding-right: 0.85rem;
        }
        [data-testid="stFileUploaderDropzone"] {
            flex-direction: column !important;
            align-items: flex-start !important;
            gap: 10px !important;
        }
    }
    @media (max-width: 900px) {
        .st-key-qg-advanced-results [data-testid="stHorizontalBlock"] {
            display: grid !important;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 0.9rem !important;
        }
        .st-key-qg-advanced-results [data-testid="column"] {
            width: auto !important;
            flex: 1 1 auto !important;
        }
    }
    @media (max-width: 600px) {
        .st-key-qg-advanced-results [data-testid="stHorizontalBlock"] {
            grid-template-columns: minmax(0, 1fr);
        }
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
for _advanced_key, _advanced_default in {
    "live_threat_intel": True,
    "advanced_ip": True,
    "advanced_dns": True,
    "advanced_ping": True,
    "advanced_http": True,
    "advanced_ssl": True,
    "advanced_redirect": True,
    "advanced_domain": True,
    "advanced_brand": True,
}.items():
    if _advanced_key not in st.session_state:
        st.session_state[_advanced_key] = _advanced_default
for key, value in {
    "url_running": False,
    "url_scan_requested": False,
    "url_completed_signature": None,
    "last_result_signature": None,
    "qr_running": False,
    "qr_scan_requested": False,
    "qr_completed_signature": None,
    "qr_scan_result": None,
}.items():
    if key not in st.session_state:
        st.session_state[key] = value


def show_status_box(message: str, bg: str, border: str) -> None:
    st.markdown(
        f"""
        <div style="
            background-color:{bg};
            color:#172B3A;
            padding:13px 16px;
            border-radius:10px;
            border:1px solid {border};
            margin:10px 0;
            font-weight:500;
        ">
            {escape(str(message))}
        </div>
        """,
        unsafe_allow_html=True,
    )


def show_success(message: str) -> None:
    show_status_box(message, "#E6F6EC", "#A7D7BC")


def show_error(message: str) -> None:
    show_status_box(message, "#FDE8E8", "#F3B7B7")


def show_info(message: str) -> None:
    show_status_box(message, "#E8F4FD", "#B3D9F5")


def normalize_url_input(value: str, language: str = "en"):
    if not value or not value.strip():
        return None, t(language, "enter_url")

    cleaned = value.strip()
    if any(char.isspace() for char in cleaned):
        return None, t(language, "url_spaces")

    if "://" not in cleaned:
        cleaned = "https://" + cleaned

    try:
        parsed = urlsplit(cleaned)
        if parsed.scheme.lower() not in ("http", "https"):
            return None, t(language, "only_http")
        if not parsed.hostname:
            return None, t(language, "invalid_url")
        return cleaned, None
    except ValueError:
        return None, t(language, "invalid_format")


def build_scan_signature(
    url: str,
    use_live_intel: bool,
    ip_check: bool,
    dns_check: bool,
    ping_check: bool,
    http_check: bool,
    domain_check: bool,
    ssl_check: bool,
    redirect_check: bool,
    brand_check: bool,
) -> str:
    payload = repr({
        "url": url,
        "live": use_live_intel,
        "ip": ip_check,
        "dns": dns_check,
        "ping": ping_check,
        "http": http_check,
        "domain": domain_check,
        "ssl": ssl_check,
        "redirect": redirect_check,
        "brand": brand_check,
    })
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def build_qr_signature(
    image_bytes: bytes,
    use_live_intel: bool,
    ip_check: bool,
    dns_check: bool,
    ping_check: bool,
    http_check: bool,
    domain_check: bool,
    ssl_check: bool,
    redirect_check: bool,
    brand_check: bool,
) -> str:
    settings = build_scan_signature(
        "",
        use_live_intel,
        ip_check,
        dns_check,
        ping_check,
        http_check,
        domain_check,
        ssl_check,
        redirect_check,
        brand_check,
    )
    return "qr:" + hashlib.sha256(image_bytes).hexdigest() + ":" + settings


def request_url_scan() -> None:
    st.session_state.url_running = True
    st.session_state.url_scan_requested = True


def request_qr_scan() -> None:
    st.session_state.qr_running = True
    st.session_state.qr_scan_requested = True


def identify_content(data: str) -> str:
    cleaned = data.strip()
    lowered = cleaned.lower()

    if lowered.startswith(("http://", "https://", "www.")):
        return "url"
    if lowered.startswith("upi:"):
        return "upi"
    if lowered.startswith("wifi:"):
        return "wifi"
    return "plain"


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
    advanced_checks: bool = False,
    ip_check: bool = False,
    dns_check: bool = False,
    ping_check: bool = False,
    http_check: bool = False,
    domain_check: bool = False,
    ssl_check: bool = False,
    redirect_check: bool = False,
    brand_check: bool = False,
    language: str = "en",
    scan_signature: str = "",
) -> None:
    if not DETECTION_AVAILABLE:
        st.session_state.url_running = False
        show_error(
            "Detection module is not connected yet. "
            "Please connect Member 3's detection module."
        )
        return

    try:
        with st.spinner(t(language, "analyzing")):
            ml_signal = get_ml_signal(url)
            result = score_url(
                url,
                ml_result=ml_signal,
                use_live_intel=use_live_intel,
                follow_redirects=redirect_check,
                use_dns_intel=dns_check or ssl_check,
                advanced_checks=False,
                ip_check=ip_check,
                dns_check=dns_check,
                ping_check=ping_check,
                http_check=http_check,
                domain_check=domain_check,
                ssl_check=ssl_check,
                redirect_check=redirect_check,
                brand_check=brand_check,
            )

        if not isinstance(result, dict):
            show_error("Invalid result received from detection module.")
            st.session_state.url_running = False
            return

        result = attach_explanation(result, language=language)
        st.session_state.last_result = result
        show_success(t(language, "analysis_complete"))
        st.session_state.url_running = False
        st.session_state.url_completed_signature = scan_signature
        st.session_state.last_result_signature = scan_signature
        record_scan(url, result)

    except Exception as error:
        st.session_state.url_running = False
        show_error("Unable to analyze the URL.")
        st.caption(str(error))


# ---------------------------------------------------------------------------
# Page layout
# ---------------------------------------------------------------------------

st.markdown(
    """
    <div class="qg-brand-card">
        <h1 style="
            color: #172B3A !important;
            font-size: 30px;
            font-weight: 850;
            margin: 0;
            background: transparent;
        ">
            🛡️ QuishGuard
        </h1>
        <p style="
            color: #5E7082 !important;
            font-size: 13px;
            margin: 4px 0 0;
        ">
            A Cybersecurity &amp; Phishing Detection App
        </p>
    </div>
    """,
    unsafe_allow_html=True,
)

# Sidebar: advanced options & language selector
language_map = {"English": "en", "తెలుగు": "te", "हिन्दी": "hi"}
language_labels = list(language_map)
current_language_index = list(language_map.values()).index(
    st.session_state.get("last_language", "en")
)
selected_language = st.session_state.get("last_language", "en")


def sidebar_option_checkbox(label: str, key: str, help_text: str) -> bool:
    return st.checkbox(label, key=key, help=help_text)


with st.sidebar:
    with st.expander(t(selected_language, "advanced_scan_options"), expanded=True):
        use_live_intel = sidebar_option_checkbox(
            t(selected_language, "live_threat_intelligence"), "live_threat_intel",
            t(selected_language, "live_threat_help"),
        )
        if not use_live_intel:
            st.caption(
                "Structural checks only. Enable live threat intel for VirusTotal/WebRisk lookups."
            )
        ip_check = sidebar_option_checkbox(
            t(selected_language, "ip_reputation_check"), "advanced_ip",
            t(selected_language, "ip_reputation_help"),
        )
        dns_check = sidebar_option_checkbox(
            t(selected_language, "dns_analysis_check"), "advanced_dns",
            t(selected_language, "dns_analysis_help"),
        )
        ping_check = sidebar_option_checkbox(
            t(selected_language, "ping_check"), "advanced_ping",
            t(selected_language, "ping_help"),
        )
        http_check = sidebar_option_checkbox(
            t(selected_language, "http_check"), "advanced_http",
            t(selected_language, "http_help"),
        )
        ssl_check = sidebar_option_checkbox(
            t(selected_language, "ssl_check"), "advanced_ssl",
            t(selected_language, "ssl_help"),
        )
        redirect_check = sidebar_option_checkbox(
            t(selected_language, "redirect_check"), "advanced_redirect",
            t(selected_language, "redirect_help"),
        )
        domain_check = sidebar_option_checkbox(
            t(selected_language, "domain_age_check"), "advanced_domain",
            t(selected_language, "domain_age_help"),
        )
        brand_check = sidebar_option_checkbox(
            t(selected_language, "brand_check"), "advanced_brand",
            t(selected_language, "brand_help"),
        )

    st.divider()
    lang_label = st.selectbox(
        t(selected_language, "explanation_language"),
        language_labels,
        index=current_language_index,
        key="language_select",
    )
    selected_language = language_map[lang_label]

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
tab1, tab2 = st.tabs([
    t(selected_language, "url_tab"),
    t(selected_language, "qr_tab"),
])

# URL scanning tab
with tab1:
    st.markdown("**" + t(selected_language, "website_url") + "**")
    st.caption(t(selected_language, "url_caption"))

    entered_url = st.text_area(
        t(selected_language, "website_url"),
        placeholder="https://example.com",
        height=76,
        key="url_security_check",
        label_visibility="collapsed",
    )

    normalized_url, normalize_error = normalize_url_input(entered_url, selected_language)
    url_signature = build_scan_signature(
        normalized_url or "",
        use_live_intel,
        ip_check,
        dns_check,
        ping_check,
        http_check,
        domain_check,
        ssl_check,
        redirect_check,
        brand_check,
    ) if normalized_url else ""
    url_already_scanned = bool(
        url_signature and st.session_state.url_completed_signature == url_signature
    )
    url_button_disabled = (
        not normalized_url
        or url_already_scanned
        or st.session_state.url_running
    )

    st.button(
        t(selected_language, "check_link"),
        key="analyze_url_button",
        width="stretch",
        disabled=url_button_disabled,
        on_click=request_url_scan,
    )

    if st.session_state.url_scan_requested:
        st.session_state.url_scan_requested = False
        url, error = normalized_url, normalize_error

        if error:
            st.session_state.url_running = False
            show_error(error)
        else:
            st.session_state.qr_scan_result = None
            analyze_url(
                url,
                use_live_intel=use_live_intel,
                follow_redirects=redirect_check,
                use_dns_intel=dns_check or ssl_check,
                advanced_checks=False,
                ip_check=ip_check,
                dns_check=dns_check,
                ping_check=ping_check,
                http_check=http_check,
                domain_check=domain_check,
                ssl_check=ssl_check,
                redirect_check=redirect_check,
                brand_check=brand_check,
                language=selected_language,
                scan_signature=url_signature,
            )
            st.rerun()

    st.caption(t(selected_language, "url_safety_caption"))

# QR scanning tab
with tab2:
    st.markdown("**" + t(selected_language, "qr_caption") + "**")

    uploaded_file = st.file_uploader(
        t(selected_language, "choose_qr"),
        type=["png", "jpg", "jpeg"],
        help=t(selected_language, "qr_upload_help"),
        label_visibility="collapsed",
        key="qr_code_upload",
    )

    if uploaded_file is not None:
        st.caption(t(selected_language, "qr_selected"))
        _, preview_col, _ = st.columns([1, 1.4, 1])

        with preview_col:
            st.image(
                uploaded_file,
                caption="QR code preview",
                width=180,
            )

    qr_signature = ""
    if uploaded_file is not None:
        qr_signature = build_qr_signature(
            uploaded_file.getvalue(),
            use_live_intel,
            ip_check,
            dns_check,
            ping_check,
            http_check,
            domain_check,
            ssl_check,
            redirect_check,
            brand_check,
        )
    qr_already_scanned = bool(
        qr_signature and st.session_state.qr_completed_signature == qr_signature
    )

    st.button(
        t(selected_language, "decode_qr"),
        key="scan_qr_button",
        width="stretch",
        disabled=uploaded_file is None or qr_already_scanned or st.session_state.qr_running,
        on_click=request_qr_scan,
    )

    if st.session_state.qr_scan_requested:
        st.session_state.qr_scan_requested = False
        st.session_state.qr_scan_result = None
        try:
            with st.spinner(t(selected_language, "processing_qr")):
                extracted_data, error = decode_qr(uploaded_file)

            if error or not extracted_data:
                st.session_state.qr_scan_result = {
                    "error": error or t(selected_language, "no_qr_data")
                }
            else:
                content_type = identify_content(extracted_data)
                scan_details = {
                    "content": extracted_data,
                    "content_type": content_type,
                    "url": "",
                    "validation_error": "",
                    "error": "",
                }
                if content_type == "url":
                    url, validation_error = normalize_url_input(
                        extracted_data, selected_language
                    )
                    scan_details["url"] = url or ""
                    scan_details["validation_error"] = validation_error or ""
                    if not validation_error:
                        analyze_url(
                            url,
                            use_live_intel=use_live_intel,
                            follow_redirects=redirect_check,
                            use_dns_intel=dns_check or ssl_check,
                            advanced_checks=False,
                            ip_check=ip_check,
                            dns_check=dns_check,
                            ping_check=ping_check,
                            http_check=http_check,
                            domain_check=domain_check,
                            ssl_check=ssl_check,
                            redirect_check=redirect_check,
                            brand_check=brand_check,
                            language=selected_language,
                            scan_signature=qr_signature,
                        )
                st.session_state.qr_scan_result = scan_details
        finally:
            st.session_state.qr_running = False
            st.session_state.qr_completed_signature = qr_signature
        st.rerun()

    qr_scan_result = st.session_state.get("qr_scan_result")
    if qr_scan_result:
        if qr_scan_result.get("error"):
            show_error(qr_scan_result["error"])
        else:
            show_success(t(selected_language, "qr_decoded"))
            st.markdown("**" + t(selected_language, "extracted_content") + "**")
            show_info(qr_scan_result["content"])
            content_label = t(
                selected_language, "content_" + qr_scan_result["content_type"]
            )
            st.caption(t(selected_language, "content_type") + ": " + content_label)
            if qr_scan_result.get("url"):
                st.markdown("**" + t(selected_language, "qr_url") + "**")
                show_info(qr_scan_result["url"])
            if qr_scan_result.get("validation_error"):
                show_error(qr_scan_result["validation_error"])
            elif qr_scan_result["content_type"] != "url":
                show_info(t(selected_language, "unsupported_qr"))

if st.session_state.get("last_result"):
    display_results(st.session_state.last_result)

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