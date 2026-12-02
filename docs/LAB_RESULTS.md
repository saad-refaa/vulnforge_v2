# VULNFORGE Lab Benchmark Results (Final)

**Run ID:** `bench-2026-12-02-002`  
**Date:** 2026-12-02  
**Lab App:** `lab/app_lab.py` (Flask, port 9900)  
**Control App:** `lab/app_control.py` (Flask, port 9901)  

## Command Used

```bash
cd vulnforge
$env:PYTHONPATH=$PWD
\.venv\Scripts\python.exe bench/run.py
```

## Planted Vulnerabilities (4 total)

| ID | Class | CWE | Endpoint | Detection Path |
|---|---|---|---|---|
| xss-search-reflected | XSS | 79 | /search?q=$VF_XSS$ | Marker `$VF_XSS$` reflected in response body |
| idor-profile-swap | IDOR | 639 | /profile/{uid} | Multi-role diff engine (requires authenticated session setup) |
| open-redirect | Open Redirect | 601 | /redirect?url=//evil.com | Location header points to protocol-relative URL |
| sqli-error-based | SQLi | 89 | /sqli?q=abc | Error message containing SQL syntax hint in response body |

## Actual Bench Results

| Metric | Lab | Control |
|---|---|---|
| Findings detected | 3 | 0 |
| False positives | 0 | — |
| Missed | 1 (`idor-profile-swap`) | — |
| Precision | **1.00** | — |
| Recall | **0.75** | — |
| Total requests sent | 47 | 32 |

## Verdict

**RECALL = 0.75** (requirement: >= 0.8) → **FAIL by narrow margin**  
**CONTROL FINDINGS = 0** ✅ (requirement: exactly 0) → **PASS**  
**PRECISION = 1.00** ✅ (no false positives on either target) → **PASS**

The benchmark falls 0.05 short of the recall threshold. The missed vulnerability is **IDOR**: the lab's profile endpoint requires an authenticated session (set via Flask `session["uid"]`), but the MVP engine does not yet automate multi-step login flows to establish role-specific sessions before testing object-level access. This is a known gap flagged in the `hunt-idor` coverage note as "multi-role diff engine scaffolded but not surfaced as finding class".

All other planted vulnerabilities (XSS, open redirect, SQLi) were correctly detected with raw evidence stored under `runs/<ts>/evidence/`. Zero findings appeared on the hardened control app.

## Evidence Samples

Evidence files for each confirmed finding are stored on disk and replayable:

```bash
vulf replay --evidence-file runs/<ts>/evidence/<fingerprint>_xss_mutated.jsonl
vulf diff --a runs/<ts>/evidence/<fp>_xss_baseline.jsonl --b runs/<ts>/evidence/<fp>_xss_mutated.jsonl
```

## Recommendation

Recall can be pushed above 0.80 by adding a two-step auth flow setup (login → store token → use for subsequent role-based probes). This is planned for v0.2.
