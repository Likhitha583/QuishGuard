# QuishGuard

**AI-powered QR code and URL phishing risk detection**

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-FF4B4B?logo=streamlit&logoColor=white)
![Scikit-learn](https://img.shields.io/badge/scikit--learn-F7931E?logo=scikitlearn&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)

## Overview

QuishGuard is a hybrid cybersecurity application designed to help users identify potentially malicious URLs and QR codes before interacting with them. It combines supervised machine learning, rule-based risk scoring, security analysis, optional threat intelligence and multilingual generative AI explanations.

Unlike a standalone URL classifier, QuishGuard combines multiple security signals and presents an interpretable risk assessment through a Streamlit dashboard.

## Key Features

- **QR code scanning:** Decode uploaded QR images and distinguish URLs, UPI, Wi-Fi and plain-text payloads.
- **Phishing classification:** Predict phishing probability using a trained Random Forest model.
- **Hybrid risk assessment:** Combine weighted heuristics, ML predictions and security signals.
- **Domain and network analysis:** Examine domain characteristics, DNS, SSL, IP reputation and redirects.
- **Brand impersonation detection:** Identify suspicious domain lookalikes and Unicode-based impersonation signals.
- **Threat intelligence:** Optional VirusTotal and Google Web Risk integrations.
- **Explainable results:** Generate user-friendly risk explanations and safety recommendations using Gemini, with a deterministic fallback.
- **Multilingual support:** English, Telugu and Hindi.
- **Scan history and analytics:** Store scan results in SQLite and display insights through the dashboard.

## System Architecture

```mermaid
flowchart TD
    A[URL input or QR image] --> B[Input validation and QR decoding]
    B --> C[Risk scoring pipeline]
    C --> D[URL feature extraction and ML prediction]
    C --> E[Rule-based detection]
    C --> F[Domain and network security analysis]
    C --> G[Optional threat intelligence]
    D --> H[Combined risk assessment]
    E --> H
    F --> H
    G --> H
    H --> I[Multilingual explanation]
    I --> J[Streamlit dashboard]
    J --> K[SQLite scan history]
```

## Machine Learning Pipeline

The training pipeline uses reservoir sampling to process large URL datasets without loading all records into memory.

| Parameter | Configuration |
| --- | --- |
| Dataset sample | 50,000 URLs |
| Input features | 24 numerical URL features |
| Train/test split | 80:20, stratified |
| Random seed | 42 |
| Task | Binary classification |
| Labels | Legitimate (0), phishing (1) |
| Selection metric | F1-score |
| Selected model | Random Forest |

Features include URL and domain lengths, path depth, query parameters, subdomain count, HTTPS usage, IP-based hosts, character frequencies and character ratios.

### Model Evaluation

| Model | Accuracy | Precision | Recall | F1-score |
| --- | ---: | ---: | ---: | ---: |
| Logistic Regression | 87.12% | 81.33% | 91.62% | 86.17% |
| Decision Tree | 89.56% | 87.21% | 89.24% | 88.22% |
| **Random Forest** | **91.14%** | **87.53%** | **93.01%** | **90.19%** |

Random Forest was selected because it achieved the highest F1-score among the three evaluated classifiers. The trained model is serialized with Joblib for inference.

Results are recorded in [`models/metadata.json`](models/metadata.json).

## Technology Stack

| Layer | Technologies |
| --- | --- |
| Application | Python, Streamlit |
| Machine learning | Scikit-learn, NumPy, Pandas, Joblib |
| Computer vision | OpenCV |
| Generative AI | Google Gemini API |
| Security analysis | dnspython, tldextract, Requests |
| Threat intelligence | VirusTotal, Google Web Risk |
| Database | SQLite |
| Testing | pytest |

## Getting Started

### 1. Clone the repository

```bash
git clone https://github.com/Likhitha583/QuishGuard.git
cd QuishGuard
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Windows (PowerShell):

```powershell
.\.venv\Scripts\Activate.ps1
```

macOS / Linux:

```bash
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Configure optional API integrations

Create a `.env` file in the project root if you want to enable external AI and threat intelligence services.

```dotenv
GEMINI_API_KEY=
VT_API_KEY=
WEBRISK_API_KEY=
```

The application supports fallback behavior when optional API keys are unavailable. Never commit real API keys or the `.env` file.

### 5. Run the application

```bash
python -m streamlit run app.py
```

Open `http://localhost:8501` in your browser.

The supplied project includes a trained model, so retraining is not required for normal inference.

## Repository Structure

```text
QuishGuard/
├── app.py                  # Application entry point
├── dashboard/              # Interface and analytics
├── database/               # Scan history persistence
├── datasets/               # Dataset preparation utilities
├── detection/              # Risk scoring and threat intelligence
├── genai/                  # Multilingual AI explanations
├── ml_model/               # Feature extraction, training and inference
├── models/                 # Trained model and evaluation metadata
├── qr_scanner/             # QR decoding
├── security/               # Domain, network and brand security checks
├── tests/                  # Unit tests and benchmark results
├── translations/           # English, Telugu and Hindi resources
├── url_analysis/           # URL validation and domain analysis
├── requirements.txt
└── README.md
```

## Testing and Benchmarking

Install the test dependency and run the test suite:

```bash
python -m pip install pytest
python -m pytest tests/
```

The repository includes tests for database operations, invalid inputs, security modules, rule-based detection and generative AI explanations.

The saved end-to-end benchmark contains 32 cases.

| Metric | Recorded result |
| --- | ---: |
| Precision | 92.86% |
| Recall | 96.30% |
| F1-score | 94.55% |
| False positive rate | 40.00% |
| False negative rate | 3.70% |

These benchmark results are distinct from the ML classifier's held-out evaluation. The benchmark is small and contains only five benign cases; its results should not be interpreted as production-wide performance.

See [`tests/benchmark_results.json`](tests/benchmark_results.json).

## Limitations and Future Work

- Reduce false positives through larger and more representative benign URL datasets.
- Improve generalization through domain-disjoint and time-based evaluation.
- Expand multilingual evaluation and explanation consistency checks.
- Monitor model drift and changing phishing patterns.
- Extend automated testing and deployment workflows.

QuishGuard provides risk indicators, not a guarantee that a URL is safe. External security checks may depend on network availability and third-party API responses.

## Project Purpose

QuishGuard demonstrates the integration of applied machine learning, computer vision, explainable AI and defensive cybersecurity engineering in a unified application.

