import streamlit as st
from urllib.parse import urlsplit
from html import escape

from decoder import decode_qr
from ui import display_results, display_history

# Connect detection module
try:
    from detection.risk_scoring import score_url
    DETECTION_AVAILABLE = True
except ImportError:
    DETECTION_AVAILABLE = False


# Page configuration
st.set_page_config(
    page_title="Quishing Detector",
    page_icon="🛡️",
    layout="wide"
)


# Custom CSS
st.markdown("""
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

/* Input boxes */
.stTextInput input,
.stTextArea textarea {
    background-color: #FFFFFF !important;
    color: #000000 !important;
    border: 1px solid #9CCFE8 !important;
    border-radius: 10px !important;
}

/* QR upload */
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

/* Buttons */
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

/* Tabs */
.stTabs [data-baseweb="tab"] {
    background-color: #DFF3FF !important;
    color: #183B56 !important;
}

.stTabs [aria-selected="true"] {
    background-color: #B9E1F5 !important;
}

/* Alert boxes */
[data-testid="stAlert"] {
    background-color: #DFF3FF !important;
    color: #000000 !important;
}

[data-testid="stAlert"] p,
[data-testid="stAlert"] span {
    color: #000000 !important;
}

/* Code boxes */
[data-testid="stCode"],
.stCode,
pre {
    background-color: #E1F2FC !important;
    color: #000000 !important;
    border-radius: 10px !important;
}

/* Metrics */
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

/* Expanders */
[data-testid="stExpander"] {
    background-color: #DFF3FF !important;
    border: 1px solid #9CCFE8 !important;
}

/* Footer */
.footer {
    color: #287DAE !important;
    text-align: center;
    font-weight: bold;
}

hr {
    border-color: #9CCFE8 !important;
}

</style>
""", unsafe_allow_html=True)


# Success message
def show_success(message):

    st.markdown(
        f"""
        <div style="
            background-color:#D9F5E3;
            color:#000000;
            padding:18px;
            border-radius:10px;
            border:1px solid #A8DDBA;
            margin:10px 0;
        ">
            {escape(str(message))}
        </div>
        """,
        unsafe_allow_html=True
    )


# Error message
def show_error(message):

    st.markdown(
        f"""
        <div style="
            background-color:#FFE0E0;
            color:#000000;
            padding:18px;
            border-radius:10px;
            border:1px solid #F5B5B5;
            margin:10px 0;
        ">
            {escape(str(message))}
        </div>
        """,
        unsafe_allow_html=True
    )


# Information message
def show_info(message):

    st.markdown(
        f"""
        <div style="
            background-color:#DFF3FF;
            color:#000000;
            padding:18px;
            border-radius:10px;
            border:1px solid #9CCFE8;
            margin:10px 0;
        ">
            {escape(str(message))}
        </div>
        """,
        unsafe_allow_html=True
    )


# Initialize scan history
if "scan_history" not in st.session_state:
    st.session_state.scan_history = []


# URL validation
def validate_url(value):

    if not value or not value.strip():
        return None, "Please enter a URL."

    value = value.strip()

    if any(char.isspace() for char in value):
        return None, "URL must not contain spaces."

    if "://" not in value:
        value = "https://" + value

    try:

        parsed = urlsplit(value)

        if parsed.scheme not in ["http", "https"]:
            return None, "Only HTTP and HTTPS URLs are supported."

        if not parsed.hostname:
            return None, "Please enter a valid URL."

        if parsed.username or parsed.password:
            return None, "URLs containing login credentials are not accepted."

        return value, None

    except ValueError:
        return None, "Invalid URL format."


# Identify QR content
def identify_content(data):

    data = data.strip()
    lower_data = data.lower()

    if lower_data.startswith(("http://", "https://", "www.")):
        return "URL"

    elif lower_data.startswith("upi:"):
        return "UPI information"

    elif lower_data.startswith("wifi:"):
        return "Wi-Fi information"

    else:
        return "Plain text"


# Analyze URL
def analyze_url(url):

    if not DETECTION_AVAILABLE:

        show_error(
            "Detection module is not connected yet. "
            "Please connect Member 3's detection module."
        )

        return

    try:

        with st.spinner("Analyzing URL..."):

            result = score_url(url, ml_result=None)

        if not isinstance(result, dict):
            show_error("Invalid result received from detection module.")
            return

        show_success("URL analysis completed successfully!")

        display_results(result)

        st.session_state.scan_history.insert(0, {
            "URL": result.get("final_url") or url,
            "Verdict": result.get("verdict", "Unavailable"),
            "Risk Score": result.get("risk_score", "Unavailable")
        })

    except Exception as error:

        show_error("Unable to analyze the URL.")
        st.caption(str(error))


# Main heading
st.markdown(
    """
    <h1 style="text-align:center;color:#183B56;">
        🛡️ Quishing Detector
    </h1>

    <p style="text-align:center;color:#287DAE;">
        Detect QR-based phishing threats before visiting websites.
    </p>
    """,
    unsafe_allow_html=True
)

st.divider()


# Input options
st.subheader("Choose Your Input Method")

tab1, tab2 = st.tabs([
    "📷 Upload QR Code",
    "🔗 Enter URL"
])


# QR Upload Section
with tab1:

    st.subheader("Upload QR Code")

    uploaded_file = st.file_uploader(
        "Choose a QR code image",
        type=["png", "jpg", "jpeg"]
    )

    if uploaded_file is not None:

        st.image(
            uploaded_file,
            caption="Uploaded QR Code",
            width=250
        )

        if st.button("Scan QR Code"):

            extracted_data, error = decode_qr(uploaded_file)

            if error:

                show_error(error)

            elif not extracted_data:

                show_error("No readable content found.")

            else:

                show_success("QR code decoded successfully!")

                st.subheader("Extracted Content")

                st.markdown(
                    f"""
                    <div style="
                        background-color:#DFF3FF;
                        color:#000000;
                        padding:18px;
                        border-radius:10px;
                        border:1px solid #9CCFE8;
                        overflow-wrap:anywhere;
                    ">
                        {escape(extracted_data)}
                    </div>
                    """,
                    unsafe_allow_html=True
                )

                content_type = identify_content(extracted_data)

                st.write("Content Type:", content_type)

                if content_type == "URL":

                    url, validation_error = validate_url(extracted_data)

                    if validation_error:

                        show_error(validation_error)

                    else:

                        st.subheader("URL Ready for Analysis")

                        st.markdown(
                            f"""
                            <div style="
                                background-color:#DFF3FF;
                                color:#000000;
                                padding:18px;
                                border-radius:10px;
                                overflow-wrap:anywhere;
                            ">
                                {escape(url)}
                            </div>
                            """,
                            unsafe_allow_html=True
                        )

                        analyze_url(url)

                else:

                    show_info(
                        "This QR code does not contain a supported "
                        "website URL. It will not be opened."
                    )


# Direct URL Input Section
with tab2:

    st.subheader("Enter Website URL")

    entered_url = st.text_area(
        "Paste the website URL here",
        placeholder="Type or paste a URL here...",
        height=70,
        key="url_security_check"
    )

    if st.button("Analyze URL"):

        url, error = validate_url(entered_url)

        if error:

            show_error(error)

        else:

            analyze_url(url)


# Scan History
st.divider()

display_history()


# Footer
st.divider()

st.markdown(
    """
    <div class="footer">
        🛡️ Quishing Detector | Stay Safe. Scan Smart.
    </div>
    """,
    unsafe_allow_html=True
)