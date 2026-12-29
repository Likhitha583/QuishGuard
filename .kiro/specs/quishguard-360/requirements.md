# QuishGuard 360° Detection Upgrade — Requirements

## Overview

Upgrade QuishGuard from a proof-of-concept phishing detector to a production-grade,
seven-layer URL and QR threat-analysis system. All changes must preserve every existing
public function signature so the Streamlit UI and current test suite continue to run
without modification. No credentials, API keys, .env values, or local SQLite files may
be exposed through any output channel.

---

## Functional Requirements

### FR-1  Lexical & Structural URL Signals

**FR-1.1** `detection/rule_engine.py` must detect these host-level anomalies and add the
named string to `rule_hits`:

| Finding name | Trigger |
|---|---|
| `excessive_subdomains` | subdomain depth ≥ 3 above eTLD+1 |
| `brand_lookalike` | Levenshtein-based similarity ≥ 0.75 to any watchlist brand |
| `punycode_domain` | any label starting with `xn--` |
| `mixed_script_domain` | labels containing chars from > 1 Unicode script |
| `numeric_host` | dotted-decimal / octal / hex / IPv4-mapped host that is not a valid registered domain |
| `ip_literal_host` | bare IP address in host field |
| `userinfo_at_symbol` | `@` present in netloc |
| `missing_tld` | host has no recognized public suffix |
| `unusual_tld` | TLD is in the high-risk suffix set (.xyz .top .tk .pw .click .gq .cf .ga .ml) |

**FR-1.2** Path/query/fragment anomalies:

| Finding name | Trigger |
|---|---|
| `risky_extension` | final or penultimate path segment ends with .exe .msi .scr .bat .cmd .ps1 .vbs .hta .apk .iso .dmg .zip .rar .7z .cab .jar .deb .rpm |
| `double_extension` | pattern like `invoice.pdf.exe` or `setup.zip.js` |
| `malware_lure_keyword` | path/query contains trojan, malware, ransomware, keylogger, dropper, crack, keygen, payload, virus-removal, fake-antivirus, warez, nulled, patch |
| `credential_harvest_path` | path matches /login /signin /verify /update /confirm /account /password /recover /reset-password /wp-login /admin-login |
| `open_redirect_param` | query param named url=, redirect=, next=, goto=, return=, returnurl=, dest=, destination=, forward=, continue= with an absolute-URL value |
| `high_entropy_token` | any path segment or query value with Shannon entropy ≥ 3.8 and length ≥ 20 |
| `lure_keywords` | existing keyword set (login verify update secure account signin confirm banking kyc wallet) |
| `url_shortener` | host in the known shortener set |
| `non_standard_port` | port present and not 80 or 443 |

**FR-1.3** An allowlist file `detection/allowlist.json` (array of registrable domains)
must zero-score any entry it matches. Allowlisted results must still record
`rule_hits: ["allowlisted"]` and set `allowlisted: true` in the score result.

**FR-1.4** A `detection/denylist.json` (array of registrable domains) must force a
`Dangerous` verdict and set `rule_hits: ["denylisted"]` regardless of other signals.

**FR-1.5** Rule weights must be declared in a single `RULE_WEIGHTS` dict. An optional
`detection/rule_weights_override.json` file loaded at import time may override any weight.

---

### FR-2  Domain, DNS & Certificate Intelligence

**FR-2.1** New module `url_analysis/dns_cert.py` must expose:

```python
def check_domain_intel(host: str, timeout_sec: float = 3.0) -> dict
```

Returned dict keys: `tls_valid (bool)`, `tls_issuer (str)`, `tls_days_remaining (int|None)`,
`mx_present (bool)`, `ns_count (int)`, `spf_present (bool)`, `dmarc_present (bool)`,
`is_newly_registered_hint (bool)`, `error (str|None)`.

**FR-2.2** DNS lookups must complete within `timeout_sec`. On any failure all bool fields
default `False`, numeric fields default `0`, and `error` captures the exception message.

**FR-2.3** Results are cached in-process (LRU, max 512 entries, TTL 30 min). No disk I/O.

**FR-2.4** DNS intel is opt-in via a `use_dns_intel: bool = False` kwarg on `score_url()`.

---

### FR-3  Redirect & Network Forensics

**FR-3.1** `url_analysis/url_validator.py` must expose a new helper (backward-compatible):

```python
def analyze_redirect_chain(chain: list[str]) -> dict
```

Returned keys: `cross_domain_hops (int)`, `scheme_downgrade (bool)`,
`final_content_type (str)`, `final_content_disposition (str)`,
`risky_final_content (bool)`.

**FR-3.2** `risky_final_content` is `True` when the last-hop Content-Type is
`application/octet-stream` or `application/x-msdownload`, or when Content-Disposition
contains `attachment` with a risky filename extension.

**FR-3.3** All redirect hops must continue to be blocked from RFC 1918 / loopback /
link-local / 169.254.169.254 (AWS metadata) addresses.

---

### FR-4  Threat Intelligence & Dataset Strategy

**FR-4.1** `detection/threat_intelligence.py` must implement a per-provider **circuit
breaker**: after 3 consecutive failures the provider is marked open for 60 s. Circuit
state is in-process only.

**FR-4.2** `check_url()` return dict must include a `freshness` key with one of:
`"live_hit"`, `"cached"`, `"clean"`, `"degraded"`, `"mocked"`. Existing `malicious_hit`
and `cache_hit` keys must be preserved.

**FR-4.3** New script `datasets/audit_dataset.py` must:
- Read all `datasets/urls_*.csv` files without loading the full dataset into RAM
- Report: total rows, class balance, duplicate URL count, TLD distribution (top 20),
  domain-leakage risk estimate, and recommended domain-stratified split strategy
- Write a JSON report to `datasets/audit_report.json`
- Never fetch external data unless `--download` flag is passed

**FR-4.4** New script `datasets/augment_dataset.py` must define (but not auto-execute)
functions to fetch from PhishTank (public JSON feed), Tranco top-1M (CSV), and OpenPhish,
each guarded by `if __name__ == "__main__"` and requiring `--source <name> --out <file>`.

---

### FR-5  Calibrated ML + Ensemble Scoring

**FR-5.1** `ml_model/predict.py`'s `predict_phishing()` must handle `None`, empty string,
and `NaN` without raising, returning the standard error dict.

**FR-5.2** `predict_phishing()` must add `model_version (str)` and
`feature_drift_warning (bool)` to its return dict.

**FR-5.3** `score_url()` signature becomes:

```python
def score_url(raw_url, ml_result=None, use_live_intel=False,
              follow_redirects=False, use_dns_intel=False) -> dict
```

All callers using positional args continue to work unchanged.

**FR-5.4** Ensemble conflict-resolution:

| Intel malicious | ML prob | Rule points | Verdict |
|---|---|---|---|
| True | any | any | Dangerous |
| False | ≥ 0.80 | ≥ 40 | Dangerous |
| False | ≥ 0.60 | ≥ 20 | Suspicious |
| False | any | ≥ 60 | Suspicious |
| False | < 0.35 | < 20 | Safe |
| False | 0.35–0.80 | < 60 | Needs Review |
| intel degraded/offline | any | any | Needs Review (if previously unknown) |

**FR-5.5** `score_url()` return dict must include new keys:
`redirect_analysis (dict)`, `dns_intel (dict)`, `model_version (str)`,
`feature_drift_warning (bool)`, `allowlisted (bool)`.

---

### FR-6  Evidence-Grounded GenAI & UX

**FR-6.1** `generate_explanation()` signature must remain unchanged. The prompt must cite
triggered rule names, ML probability, model version, redirect hop count, intel freshness,
and DNS intel summary. The prompt must explicitly instruct the model not to fabricate
findings absent from the input.

**FR-6.2** `generate_explanation()` must respect an optional `language` key in
`score_result` (`"en"`, `"te"`, `"hi"`). Domain names, IPs, scores, and rule names stay
in ASCII regardless of language.

**FR-6.3** `display_results()` in `dashboard/ui.py` must render a collapsible
"Signal Breakdown" expander listing each triggered rule, its weight, and a one-line
plain-English description. URL values must be **defanged** (`hxxps://`, dots replaced
with `[.]` in the domain portion) in the display layer only.

**FR-6.4** `display_history()` must continue to work with both the SQLite row format
and the in-memory session-state format.

**FR-6.5** `app.py` sidebar must add an "Explanation Language" selector
(English / Telugu / Hindi) and pass the choice into `attach_explanation`.

---

### FR-7  Evaluation Harness

**FR-7.1** `tests/benchmark.py` must:
- Define `BENCHMARK_SUITE`: a list of `(url, expected_verdict, category)` tuples covering
  Safe baselines, SSRF blocks, malformed numeric hosts, non-URL QR payloads, brand
  lookalikes, credential-phishing paths, malware/exe lures, redirect-chain URLs, and
  high-entropy token URLs
- Run `score_url()` on each with `use_live_intel=False`
- Output per-category Precision, Recall, F1, FPR, FNR, and a full confusion matrix
- Write results to `tests/benchmark_results.json`
- Exit 0 when overall F1 ≥ 0.80, else exit 1

**FR-7.2** Existing tests must pass without modification.

**FR-7.3** New `tests/test_rule_engine.py` must assert detection of: risky extensions,
double extensions, malware lure keywords, allowlisted domains, open-redirect params, and
high-entropy tokens.

---

## Non-Functional Requirements

| ID | Requirement |
|---|---|
| NFR-1 | No credential, API key, or .env value may appear in any log, Streamlit output, or test output. `.gitignore` must include `.env` and `scan_history.db`. |
| NFR-2 | All existing public function signatures must remain callable with their existing positional arguments. |
| NFR-3 | Every external call (DNS, TLS, threat-intel APIs) must degrade gracefully. The system must return a verdict using local signals when all external sources are offline. |
| NFR-4 | `score_url()` with all network options disabled must complete in < 500 ms. |
| NFR-5 | All detection modules must use Python `logging`, not bare `print()`, except `run_tests()` / `__main__` stubs. |
| NFR-6 | Dataset audit, training, and benchmark scripts must produce identical outputs given the same inputs and `RANDOM_STATE = 42`. |
