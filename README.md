# QuishGuard



\# 🛡️ QuishGuard



A full-stack QR and URL phishing risk scanner combining deterministic security rules, machine learning signals, optional live threat intelligence, and multilingual GenAI explanations (\*\*English\*\*, \*\*Telugu\*\*, \*\*Hindi\*\*).



\## Live Deployment



| Service | URL | Notes |

| :--- | :--- | :--- |

| \*\*Web App\*\* | `<ADD\_DEPLOYED\_URL\_HERE>` | Streamlit frontend \& scanner \*(pending Teammate A deploy)\* |

| \*\*Repository\*\* | `https://github.com/Likhitha583/QuishGuard` | Active branch: `feat/pre-commit-audit` |



> \*\*Graceful fallback:\*\* Live threat intelligence APIs are optional. If `VT\_API\_KEY` or `WEBRISK\_API\_KEY` are not set in the host environment, QuishGuard runs deterministic structural, DNS/SSL, redirect, and brand checks without crashing.



\---



\## Architecture Overview



```text

\[ URL Input / QR Image Upload ]

&#x20;             │

&#x20;             ▼

&#x20;  qr\_scanner/decoder.py          (decodes QR → URL / UPI / Wi-Fi / plain text)

&#x20;             │

&#x20;             ▼

&#x20;  detection/risk\_scoring.py      (orchestrates scoring pipeline)

&#x20;    ├── detection/rule\_engine.py          (weighted heuristic rules)

&#x20;    ├── security/brand\_detection.py       (lookalike, subdomain, IDN/homograph checks)

&#x20;    ├── security/ip\_intelligence.py       (IP type, abuse reports, threat intel)

&#x20;    ├── url\_analysis/domain\_analysis.py   (domain parsing \& age/RDAP)

&#x20;    └── ml\_model/predict.py               (phishing probability signal)

&#x20;             │

&#x20;             ▼

&#x20;  genai/explanation.py           (localized EN / TE / HI explanation \& advice)

&#x20;             │

&#x20;             ▼

&#x20;  dashboard/ui.py + database/history.py   (4-card results UI + SQLite history)

