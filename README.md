# QuishGuard
🛡️ QuishGuard – QR-Based Phishing Detection

QuishGuard is a cybersecurity application that detects QR-based phishing (quishing) attacks by analyzing QR codes and URLs before users visit potentially harmful websites.

🚀 Key Features

- Upload and decode QR code images.
- Enter website URLs manually.
- Detect suspicious URLs and phishing indicators.
- Identify brand impersonation and homograph domains.
- Analyze IP, DNS, HTTP, SSL and redirects.
- Generate risk scores (0–100).
- Classify URLs as Safe, Suspicious or Dangerous.
- Provide AI-based explanations in English, Telugu and Hindi.
- Maintain scan history and security statistics.

🌐 Live Demo

Deployment URL: [Add Teammate A's deployed URL here]

GitHub: https://github.com/Likhitha583/QuishGuard

🏗️ Project Structure

QuishGuard/
├── app.py
├── dashboard/
│   └── ui.py
├── qr_scanner/
│   └── decoder.py
├── security/
├── detection/
├── url_analysis/
├── translations/
├── tests/
├── requirements.txt
└── .env.example

⚙️ Installation & Setup

1. Clone the repository

git clone https://github.com/Likhitha583/QuishGuard.git
cd QuishGuard

2. Create and activate virtual environment

python -m venv .venv
.venv\Scripts\activate

3. Install dependencies

pip install -r requirements.txt

4. Configure environment variables

copy .env.example .env

Add the required API keys to ".env".

5. Run the application

streamlit run app.py

6. Run tests

pytest tests/ -v

🔍 Threat Intelligence Status

Status| Description
Off| Threat intelligence disabled.
No API Keys| API credentials not configured.
Degraded| Some services unavailable.
Live| Configured services operating.

🔐 Privacy & Security

- Potentially harmful websites are not automatically opened.
- SSRF protection should restrict unsafe network requests.
- API keys must be stored securely.
- ".env" and "scan_history.db" must not be uploaded to GitHub.
- A Safe result does not guarantee that a website is harmless.

⚠️ Verification Notes

Before the final demonstration:

- Test QR decoding with valid, invalid and blurry images.
- Verify IP reputation aggregation.
- Check DNS, SSL, HTTP and redirect analysis.
- Test risk scoring and AI explanations.
- Verify multilingual output and scan history.
- Check behaviour when threat intelligence services are unavailable.

👥 Team Contributions

Member| Responsibility
Member 1| QR Scanner & Frontend
Member 2| Machine Learning
Member 3| Security & Risk Detection
Member 4| Generative AI Integration

🛠️ Troubleshooting

- ModuleNotFoundError: Install dependencies and activate ".venv".
- Streamlit not found: Run "python -m streamlit run app.py".
- QR decoding error: Check image quality and format.
- API failure: Verify API keys and internet connection.

---

QuishGuard – Scan Smart. Stay Safe. 🛡️