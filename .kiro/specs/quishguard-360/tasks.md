# QuishGuard 360° Detection Upgrade — Tasks

## Task 1 — Extend Rule Engine (FR-1)

**Files:** `detection/rule_engine.py`, `detection/allowlist.json`,
`detection/denylist.json`, `detection/rule_weights_override.json`

- [ ] Add all new rule detector functions (`_detect_unusual_tld`, `_detect_mixed_script`,
      `_detect_risky_extension`, `_detect_double_extension`, `_detect_malware_lure_keyword`,
      `_detect_credential_harvest_path`, `_detect_open_redirect_param`,
      `_detect_high_entropy_token`)
- [ ] Update `RULE_WEIGHTS` with all new and existing rules
- [ ] Load `allowlist.json` and `denylist.json` at module level with file-mtime caching
- [ ] Load `rule_weights_override.json` at module level and merge into `RULE_WEIGHTS`
- [ ] Update `evaluate_rules()` to call all new detectors and return `allowlisted`,
      `denylisted` keys
- [ ] Create `detection/allowlist.json` with a default set of trusted domains
- [ ] Create `detection/denylist.json` as an empty array
- [ ] Create `detection/rule_weights_override.json` as an empty object template

## Task 2 — DNS & Certificate Intelligence (FR-2)

**Files:** `url_analysis/dns_cert.py`

- [ ] Implement `check_domain_intel(host, timeout_sec=3.0) -> dict`
- [ ] TLS check using stdlib `ssl` + `socket` with timeout
- [ ] DNS checks using `dns.resolver` (MX, NS, TXT for SPF/DMARC) with timeout
- [ ] In-process LRU cache (max 512, TTL 30 min)
- [ ] Graceful fallback: all failures return safe defaults + error message
- [ ] Newly-registered heuristic (single NS + no MX + no SPF + no DMARC)

## Task 3 — Redirect Forensics (FR-3)

**Files:** `url_analysis/url_validator.py`

- [ ] Implement `analyze_redirect_chain(chain: list[str]) -> dict`
- [ ] Cross-domain hop counting using `tldextract`
- [ ] Scheme downgrade detection (https → http)
- [ ] Final-hop HEAD request with SSRF guard and 4 s timeout
- [ ] Content-Type and Content-Disposition inspection
- [ ] `risky_final_content` flag logic

## Task 4 — Threat Intelligence Circuit Breaker (FR-4)

**Files:** `detection/threat_intelligence.py`

- [ ] Add `_CircuitState` dataclass and `_CIRCUITS` dict
- [ ] Wrap `query_virustotal()` with circuit-breaker guard
- [ ] Wrap `query_webrisk()` with circuit-breaker guard
- [ ] Add `freshness` key to `check_url()` return dict
- [ ] Preserve all existing keys (`malicious_hit`, `cache_hit`, `virustotal`, `webrisk`)

## Task 5 — ML Robustness & Metadata (FR-5)

**Files:** `ml_model/predict.py`

- [ ] Add None / NaN / empty-string input guard at top of `predict_phishing()`
- [ ] Load `models/metadata.json` once at module level
- [ ] Add `model_version` to return dict
- [ ] Add `feature_drift_warning` logic (ratio features outside [0,1] or NaN)
- [ ] Preserve all existing return keys

## Task 6 — Ensemble Scoring Upgrade (FR-5)

**Files:** `detection/risk_scoring.py`

- [ ] Add `use_dns_intel=False` kwarg to `score_url()`
- [ ] Call `check_domain_intel()` when `use_dns_intel=True`
- [ ] Call `analyze_redirect_chain()` after redirect tracing
- [ ] Implement `_ensemble_verdict()` with the full conflict-resolution table
- [ ] Add all new keys to the return dict
      (`redirect_analysis`, `dns_intel`, `model_version`, `feature_drift_warning`,
      `allowlisted`, `denylisted`)
- [ ] Handle `Needs Review` verdict in all downstream callers

## Task 7 — GenAI Evidence-Grounded Prompt (FR-6)

**Files:** `genai/explanation.py`

- [ ] Update `_build_prompt()` to include rule weights, ML prob, model version,
      redirect hops, intel freshness, DNS intel summary
- [ ] Add "do not fabricate" instruction to prompt
- [ ] Add language instruction lookup and injection
- [ ] Update `generate_explanation()` to pass language instruction through
- [ ] Update `fallback_explanation()` to cover `Needs Review` verdict

## Task 8 — UI: Signal Breakdown & Defanging (FR-6)

**Files:** `dashboard/ui.py`

- [ ] Implement `_defang_url(url: str) -> str`
- [ ] Add `RULE_DESCRIPTIONS` dict mapping every rule name to a plain-English sentence
- [ ] Add "Signal Breakdown" collapsible expander to `display_results()`
- [ ] Import `RULE_WEIGHTS` from rule_engine for weight display
- [ ] Apply `_defang_url()` to all URL fields rendered in `display_results()`
- [ ] Import `urlsplit` for defanging (already available in stdlib)

## Task 9 — App Sidebar: Language & DNS Options (FR-6)

**Files:** `app.py`

- [ ] Add `use_dns_intel` checkbox to sidebar
- [ ] Add "Explanation Language" selectbox to sidebar
- [ ] Pass `use_dns_intel` to `analyze_url()` and then to `score_url()`
- [ ] Update `attach_explanation()` to inject `language` key into result before
      calling `generate_explanation()`
- [ ] Handle `Needs Review` verdict in `show_*` helper calls

## Task 10 — Dataset Audit Script (FR-4)

**Files:** `datasets/audit_dataset.py`

- [ ] Stream all `datasets/urls_*.csv` in 100 k-row chunks
- [ ] Collect: total rows, class balance, duplicate count, TLD distribution, domain set
- [ ] Estimate domain leakage for random split vs. domain-stratified split
- [ ] Write `datasets/audit_report.json`
- [ ] Add `--download` guard (raises NotImplementedError when not passed)
- [ ] Add `if __name__ == "__main__"` entry point with argparse

## Task 11 — Dataset Augmentation Stubs (FR-4)

**Files:** `datasets/augment_dataset.py`

- [ ] Define `fetch_phishtank(out_path)`, `fetch_tranco(out_path)`,
      `fetch_openphish(out_path)` functions
- [ ] Guard all execution behind `if __name__ == "__main__"` + `--source` / `--out` args
- [ ] Add docstrings describing feed URLs, format, and license

## Task 12 — Benchmark Harness (FR-7)

**Files:** `tests/benchmark.py`

- [ ] Define `BENCHMARK_SUITE` with ≥ 30 entries spanning all categories
- [ ] Implement `run_benchmark()` calling `score_url()` for each entry
- [ ] Calculate per-category and overall Precision, Recall, F1, FPR, FNR
- [ ] Build confusion matrix across all four verdict classes
- [ ] Write `tests/benchmark_results.json`
- [ ] Exit 0 when overall F1 ≥ 0.80, else exit 1
- [ ] Add `if __name__ == "__main__"` entry point

## Task 13 — Rule Engine Unit Tests (FR-7)

**Files:** `tests/test_rule_engine.py`

- [ ] Test risky extension detection
- [ ] Test double extension detection
- [ ] Test malware lure keyword detection
- [ ] Test allowlisted domain returns `allowlisted=True` and score=0
- [ ] Test open-redirect param detection
- [ ] Test high-entropy token detection
- [ ] Test unusual TLD detection
- [ ] Test credential harvest path detection
- [ ] Test denylist returns `denylisted=True` and score=100

## Task 14 — Requirements File & .gitignore (NFR-1)

**Files:** `requirements.txt`, `.gitignore`

- [ ] Add `dnspython` to requirements.txt
- [ ] Verify `.env` and `scan_history.db` are in `.gitignore`

## Completion Criteria

All tasks complete when:
1. `python -m pytest tests/ -v` passes with 0 failures
2. `python tests/benchmark.py` exits 0 (overall F1 ≥ 0.80)
3. `python -m py_compile` succeeds for every modified file
4. `streamlit run app.py --server.headless true` starts without import errors
