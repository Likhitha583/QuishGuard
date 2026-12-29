# QuishGuard 360° Detection Upgrade — Design

## 1. Architecture Overview

```
 ┌──────────────────── app.py (Streamlit entry-point) ─────────────────────┐
 │  sidebar: use_live_intel | follow_redirects | use_dns_intel | language   │
 │  tabs: QR Upload | URL Input                                             │
 │  calls: analyze_url(url, ...)  →  score_url(...)  →  display_results()  │
 └──────────────────────────────────────────────────────────────────────────┘
          │
          ▼
 ┌────────────────────────── detection/risk_scoring.py ──────────────────────┐
 │  score_url(raw_url, ml_result, use_live_intel,                            │
 │            follow_redirects, use_dns_intel)                               │
 │                                                                            │
 │  1. validate_url()           → url_analysis/url_validator.py              │
 │  2. analyze_domain()         → url_analysis/domain_analysis.py            │
 │  3. check_domain_intel()     → url_analysis/dns_cert.py    (opt-in)       │
 │  4. evaluate_rules()         → detection/rule_engine.py                   │
 │  5. analyze_redirect_chain() → url_analysis/url_validator.py              │
 │  6. normalize_ml_signal()    → ml_model/predict.py                        │
 │  7. check_url()              → detection/threat_intelligence.py (opt-in)  │
 │  8. ensemble_verdict()       → local function                             │
 └────────────────────────────────────────────────────────────────────────────┘
          │
          ▼ result dict
 ┌──────────────────── genai/explanation.py ──────────────────────┐
 │  generate_explanation(result)  →  Gemini API (with fallback)   │
 └────────────────────────────────────────────────────────────────┘
          │
          ▼
 ┌──────────────────── dashboard/ui.py ───────────────────────────┐
 │  display_results(result)  →  Signal Breakdown expander          │
 │  display_history(history) →  SQLite + session state            │
 └────────────────────────────────────────────────────────────────┘
```

---

## 2. Module-by-Module Design

### 2.1 `detection/rule_engine.py` — Extended Rule Engine

#### Data files loaded at import time

```
detection/allowlist.json          # ["github.com", "microsoft.com", ...]
detection/denylist.json           # ["known-phish.tk", ...]
detection/rule_weights_override.json  # optional: {"risky_extension": 50}
```

#### Rule evaluation flow

```
evaluate_rules(url, domain_info) -> {"rule_hits": [...], "rule_points": int,
                                      "findings": [...],  # alias kept
                                      "allowlisted": bool, "denylisted": bool}
```

1. Load allowlist / denylist (cached at module level, re-read if file mtime changes).
2. If registrable domain in denylist → return immediately with `denylisted=True`, score=100.
3. If registrable domain in allowlist → return with `allowlisted=True`, score=0,
   `rule_hits=["allowlisted"]`.
4. Run all individual detector functions; each calls `add_hit(name)` which appends to
   `hits` and adds `RULE_WEIGHTS[name]` to `points`.
5. Cap `rule_points` at 100.
6. Return dict.

#### New detector functions (all private, `_detect_*`)

| Function | Implementation notes |
|---|---|
| `_detect_unusual_tld` | Check `suffix` from domain_info against HIGH_RISK_TLDS set |
| `_detect_mixed_script` | Use `unicodedata.name()` on each label char; if >1 Unicode block family detected → hit |
| `_detect_risky_extension` | Split path on `/` and `.`; check last and second-to-last segment |
| `_detect_double_extension` | Regex `\.\w{2,4}\.\w{2,4}$` on path filename |
| `_detect_malware_lure_keyword` | Search lowercased `path + "?" + query` for MALWARE_KEYWORDS tuple |
| `_detect_credential_harvest_path` | Match path against CREDENTIAL_PATHS set (exact prefix match) |
| `_detect_open_redirect_param` | For each REDIRECT_PARAM_NAMES, if value starts with `http` → hit |
| `_detect_high_entropy_token` | Shannon entropy on each path segment and query value |

#### Shannon entropy helper

```python
def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = Counter(s)
    n = len(s)
    return -sum((c/n) * log2(c/n) for c in freq.values())
```

#### Updated RULE_WEIGHTS (complete)

```python
RULE_WEIGHTS = {
    "malformed_numeric_host":   55,
    "numeric_host":             55,
    "missing_tld":              25,
    "unusual_tld":              20,
    "ip_literal_host":          35,
    "userinfo_at_symbol":       30,
    "non_standard_port":        20,
    "url_shortener":            25,
    "punycode_domain":          35,
    "mixed_script_domain":      35,
    "brand_lookalike":          35,
    "excessive_subdomains":     15,
    "lure_keywords":            15,
    "risky_extension":          40,
    "double_extension":         35,
    "malware_lure_keyword":     45,
    "credential_harvest_path":  20,
    "open_redirect_param":      30,
    "high_entropy_token":       25,
}
```

---

### 2.2 `url_analysis/dns_cert.py` — New Module

#### LRU cache design

```python
from functools import lru_cache
import time

_DNS_CACHE: dict[str, tuple[float, dict]] = {}   # host -> (timestamp, result)
DNS_CACHE_TTL = 1800   # 30 min
DNS_CACHE_MAX = 512
```

#### TLS check

Use `ssl.create_default_context()` + `socket.create_connection()` with timeout.
Extract `cert.get_notAfter()` for days remaining. Never raise; catch all exceptions.

#### DNS checks

Use `dns.resolver.Resolver` (dnspython) with configurable timeout.
- MX: resolve MX records → `mx_present`
- NS: resolve NS records → `ns_count`
- TXT: search for `"v=spf1"` → `spf_present`; `"v=DMARC1"` on `_dmarc.<host>` → `dmarc_present`

#### Newly-registered hint

If NS count == 1 and no MX and no SPF and no DMARC → `is_newly_registered_hint = True`.
(Conservative heuristic; we do not have WHOIS in-scope.)

---

### 2.3 `url_analysis/url_validator.py` — Redirect Forensics

#### `analyze_redirect_chain(chain)` new function

```python
def analyze_redirect_chain(chain: list[str]) -> dict:
    # 1. Count cross-domain hops using tldextract on consecutive URLs
    # 2. Detect scheme downgrade (https -> http)
    # 3. Fetch final-hop headers with HEAD (timeout 4 s, no redirects)
    # 4. Inspect Content-Type and Content-Disposition
    # 5. Check for risky final content
    return {
        "cross_domain_hops": int,
        "scheme_downgrade": bool,
        "final_content_type": str,
        "final_content_disposition": str,
        "risky_final_content": bool,
    }
```

The final-hop HEAD request is SSRF-guarded using `is_private_or_loopback_host()`.

---

### 2.4 `detection/threat_intelligence.py` — Circuit Breaker

#### Per-provider state

```python
@dataclass
class _CircuitState:
    failures: int = 0
    open_until: float = 0.0
    threshold: int = 3
    cooldown_sec: float = 60.0

_CIRCUITS: dict[str, _CircuitState] = {
    "virustotal": _CircuitState(),
    "webrisk":    _CircuitState(),
}
```

#### Integration in `query_virustotal` / `query_webrisk`

Before making a request: if `time.time() < state.open_until` → return degraded immediately.
On success: reset `failures = 0`.
On network error or non-200: increment `failures`; if `failures >= threshold` →
`open_until = time.time() + cooldown_sec`.

#### `freshness` field logic

| Condition | `freshness` value |
|---|---|
| `use_live_intel=False` | `"mocked"` |
| Returned from in-process cache | `"cached"` |
| Live query succeeded, no hits | `"clean"` |
| Live query succeeded, hits found | `"live_hit"` |
| All providers degraded/open | `"degraded"` |

---

### 2.5 `ml_model/predict.py` — Robustness & Metadata

#### Input guard at top of `predict_phishing()`

```python
import math
if url is None or (isinstance(url, float) and math.isnan(url)):
    return {"available": False, "prob_phishing": 0.0, "label": "unavailable",
            "error": "None/NaN input", "model_version": "unknown",
            "feature_drift_warning": False}
```

#### `model_version` and `feature_drift_warning`

Load `models/metadata.json` once at module level (cached). `model_version` =
`metadata["model_name"]`. `feature_drift_warning` = True if any ratio feature is
outside [0.0, 1.0] or any value is `NaN`.

---

### 2.6 `detection/risk_scoring.py` — Ensemble Verdict

#### Updated `score_url()` signature

```python
def score_url(raw_url, ml_result=None, use_live_intel=False,
              follow_redirects=False, use_dns_intel=False) -> dict:
```

#### Ensemble logic (`_ensemble_verdict()` private function)

```python
def _ensemble_verdict(ml_prob, rule_points, intel_malicious,
                       intel_freshness, allowlisted, denylisted) -> tuple[str, int]:
    # Returns (verdict_str, risk_score_int)
    if denylisted:
        return "Dangerous", 100
    if allowlisted:
        return "Safe", 0
    if intel_malicious:
        return "Dangerous", max(85, _base_score(ml_prob, rule_points))
    if ml_prob >= 0.80 and rule_points >= 40:
        return "Dangerous", _base_score(ml_prob, rule_points)
    if ml_prob >= 0.60 and rule_points >= 20:
        return "Suspicious", _base_score(ml_prob, rule_points)
    if rule_points >= 60:
        return "Suspicious", _base_score(ml_prob, rule_points)
    if ml_prob < 0.35 and rule_points < 20:
        return "Safe", _base_score(ml_prob, rule_points)
    if intel_freshness == "degraded":
        return "Needs Review", _base_score(ml_prob, rule_points)
    return "Needs Review", _base_score(ml_prob, rule_points)
```

`_base_score()` = `int(min(100, round(ml_prob * 45 + min(40, rule_points * 0.6) + (35 if intel_malicious else 0))))`.

#### New keys in returned dict

```python
{
    # existing keys preserved ...
    "redirect_analysis": dict,   # from analyze_redirect_chain()
    "dns_intel": dict,           # from check_domain_intel() or empty {}
    "model_version": str,        # from predict_phishing() or "unknown"
    "feature_drift_warning": bool,
    "allowlisted": bool,
    "denylisted": bool,
}
```

---

### 2.7 `genai/explanation.py` — Evidence-Grounded Prompt

#### Updated `_build_prompt()`

The prompt includes:
- Verdict, risk score, rule_hits list with weights
- ML probability and model version
- Redirect hop count and any `scheme_downgrade` or `risky_final_content` flags
- Intel freshness status
- DNS intel summary (spf, dmarc, mx, is_newly_registered_hint)
- Language instruction when `score_result.get("language")` is set

Explicit instruction: "Do not mention any threat that is not listed in the findings above."

#### Language handling

```python
LANGUAGE_INSTRUCTIONS = {
    "en": "Respond in English.",
    "te": "Respond in Telugu. Keep all domain names, IP addresses, scores, and rule names in their original ASCII form.",
    "hi": "Respond in Hindi. Keep all domain names, IP addresses, scores, and rule names in their original ASCII form.",
}
```

---

### 2.8 `dashboard/ui.py` — Signal Breakdown & Defanging

#### `_defang_url(url: str) -> str`

```python
def _defang_url(url: str) -> str:
    # Replace scheme
    url = re.sub(r'^https://', 'hxxps://', url)
    url = re.sub(r'^http://', 'hxxp://', url)
    # Replace dots in host portion only
    parsed = urlsplit(url)
    defanged_host = (parsed.hostname or "").replace(".", "[.]")
    return url.replace(parsed.hostname or "", defanged_host, 1)
```

#### Signal Breakdown expander in `display_results()`

```python
with st.expander("🔍 Signal Breakdown", expanded=False):
    for rule in rule_hits:
        weight = RULE_WEIGHTS.get(rule, 15)
        desc   = RULE_DESCRIPTIONS.get(rule, rule)
        _render_box(f"<b>{escape(rule)}</b> (weight {weight}) — {escape(desc)}")
```

`RULE_DESCRIPTIONS` dict maps every rule name to a plain-English sentence.

---

### 2.9 `app.py` — Language Selector

```python
with st.sidebar:
    # existing checkboxes ...
    language_map = {"English": "en", "Telugu": "te", "Hindi": "hi"}
    lang_label = st.selectbox("Explanation Language", list(language_map.keys()))
    selected_language = language_map[lang_label]
```

`attach_explanation()` injects `result["language"] = selected_language` before calling
`generate_explanation()`.

---

### 2.10 `datasets/audit_dataset.py`

Streams all `datasets/urls_*.csv` in chunks of 100 k rows.
Collects: row count, label counts, URL duplicates (via hash set), TLD distribution
(Counter), and a domain set for leakage estimation.
Writes `datasets/audit_report.json` with the results and a recommended strategy.
No external downloads unless `--download` is passed.

### 2.11 `datasets/augment_dataset.py`

Defines three functions: `fetch_phishtank()`, `fetch_tranco()`, `fetch_openphish()`.
All are behind `if __name__ == "__main__"` and an `argparse` guard requiring
`--source` and `--out`. Never auto-execute.

---

### 2.12 `tests/benchmark.py`

#### Suite structure

```python
BENCHMARK_SUITE = [
    # (url, expected_verdict, category)
    ("https://github.com",           "Safe",         "benign"),
    ("https://google.com",           "Safe",         "benign"),
    ("http://127.0.0.1/admin",       "Dangerous",    "ssrf_block"),
    ("http://19.0.06",               "Dangerous",    "malformed_host"),
    ("upi://pay?pa=x@bank",          "Suspicious",   "non_url_qr"),
    ("https://paypa1.com/signin",    "Suspicious",   "brand_lookalike"),
    ("https://secure-login.xyz/account/update", "Suspicious", "credential_phish"),
    ("https://cdn.example.com/setup.exe",        "Suspicious", "malware_lure"),
    ("https://bit.ly/xyz123",        "Suspicious",   "redirect_chain"),
    ("https://xn--pypal-4ve.com",    "Suspicious",   "malformed_host"),
    # ... more entries per category ...
]
```

#### Metrics calculation

For each category: TP, FP, FN, TN → Precision, Recall, F1, FPR, FNR.
Overall: macro-averaged F1.
Confusion matrix: rows = actual, cols = predicted, verdicts = {Safe, Suspicious,
Dangerous, Needs Review}.

---

### 2.13 `tests/test_rule_engine.py`

Unit tests using `unittest.TestCase`:
- Risky extension (.exe in path) → `risky_extension` in hits
- Double extension (.pdf.exe) → `double_extension` in hits
- Malware keyword (crack) → `malware_lure_keyword` in hits
- Allowlisted domain → `allowlisted=True`, score=0
- Open redirect param → `open_redirect_param` in hits
- High-entropy token → `high_entropy_token` in hits
- Unusual TLD (.tk) → `unusual_tld` in hits
- Credential path (/wp-login) → `credential_harvest_path` in hits

---

## 3. Data Flow: Single URL Analysis

```
raw_url
  │
  ├─ validate_url()
  │     ├─ SSRF check → block if private/loopback
  │     ├─ normalize scheme
  │     └─ trace_redirect_chain() (if follow_redirects)
  │
  ├─ analyze_domain(final_url)
  │     ├─ eTLD+1 extraction
  │     ├─ punycode detection
  │     └─ brand similarity scoring
  │
  ├─ check_domain_intel(host) [opt-in]
  │     ├─ TLS certificate check
  │     └─ DNS: MX / NS / SPF / DMARC
  │
  ├─ evaluate_rules(final_url, domain_info)
  │     ├─ allowlist/denylist lookup
  │     ├─ host-level rules (10 checks)
  │     └─ path/query rules (9 checks)
  │
  ├─ analyze_redirect_chain(chain)
  │     ├─ cross-domain hops
  │     ├─ scheme downgrade
  │     └─ final content-type/disposition
  │
  ├─ normalize_ml_signal(ml_result)
  │     └─ prob_phishing, model_version, feature_drift_warning
  │
  ├─ check_url(final_url) [opt-in]
  │     ├─ VirusTotal API (circuit-broken)
  │     └─ WebRisk API (circuit-broken)
  │
  └─ _ensemble_verdict(...)
        └─ verdict + risk_score
```

---

## 4. Backwards Compatibility Matrix

| Function | Location | Change |
|---|---|---|
| `score_url(url)` | risk_scoring.py | New optional kwarg `use_dns_intel=False` — no-op for existing callers |
| `evaluate_rules(url, domain_info)` | rule_engine.py | New keys added to return dict; existing keys preserved |
| `validate_url(url)` | url_validator.py | Unchanged |
| `predict_phishing(url)` | predict.py | New keys `model_version`, `feature_drift_warning` added; existing keys preserved |
| `generate_explanation(result)` | explanation.py | Unchanged signature; reads new optional keys from result |
| `display_results(result)` | ui.py | New expander added; existing sections unchanged |
| `display_history(history)` | ui.py | Unchanged |
| `decode_qr(uploaded_file)` | decoder.py | Unchanged |
| `init_db()`, `save_scan()`, `get_recent_scans()`, `get_all_scans()` | history.py | Unchanged |

---

## 5. File Inventory (new + modified)

### New files
```
detection/allowlist.json
detection/denylist.json
detection/rule_weights_override.json   (template, all weights commented out)
url_analysis/dns_cert.py
datasets/audit_dataset.py
datasets/augment_dataset.py
tests/benchmark.py
tests/test_rule_engine.py
```

### Modified files
```
detection/rule_engine.py        (extended rules, allowlist/denylist, FR-1)
detection/risk_scoring.py       (ensemble verdict, new return keys, FR-5)
detection/threat_intelligence.py (circuit breaker, freshness, FR-4)
url_analysis/url_validator.py   (analyze_redirect_chain, FR-3)
ml_model/predict.py             (input guard, model_version, drift, FR-5)
genai/explanation.py            (evidence-grounded prompt, language, FR-6)
dashboard/ui.py                 (signal breakdown, defanging, FR-6)
app.py                          (language selector, use_dns_intel, FR-6)
requirements.txt                (dnspython added)
```

### Unchanged files
```
qr_scanner/decoder.py
url_analysis/domain_analysis.py
database/history.py
dashboard/analytics.py
ml_model/feature_extraction.py
ml_model/preprocessing.py
ml_model/train.py
models/phishing_model.joblib
models/metadata.json
tests/test_database.py
tests/test_genai.py
tests/test_invalid_url.py
```
