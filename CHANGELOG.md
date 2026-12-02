# CHANGELOG

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).

## [0.1.0] - 2026-12-02 — Initial release (MVP)

### Added
- Core engine pipeline: scope intake → asset discovery → surface mapping → per-class testing → validation → dedup → reporting (`vulf/engine.py`)
- Scope guard chokepoint with domain/CIDR/regex matching and out-of-scope enforcement (`vulf/scope_guard.py`)
- Async transport layer with rate limiting, request budgeting, backoff, evidence capture per probe (`vulf/transport.py`)
- Deterministic payload generators for XSS, SQLi, SSTI, SSRF, LFI, open redirect, host header, CSRF, cache poisoning (`vulf/mutations.py`)
- Per-class boolean-gate validators with confidence scoring (`vulf/validators.py`)
- SQLite-backed dedup store enabling `--resume` across runs (`vulf/dedup.py`)
- Pluggable reasoner interface with strict JSON contract (`vulf/reasoner.py`)
- Secret redaction layer covering JWTs, AWS keys, bearer tokens, auth cookies (`vulf/_secret_redact.py`)
- HackerOne/Bugcrowd-style Markdown report writer (`vulf/report_writer.py`)
- Depth-1 recursive HTML crawler with static-extension exclusion (`vulf/crawler.py`)
- Typer-based CLI: `vulf run`, `vulf replay`, `vulf diff` (`vulf/main.py`)
- Evidence-first data model: Finding / Candidate / EvidenceRef pydantic schemas (`vulf/models.py`)
- Lab apps: intentionally-vulnerable Flask target (`lab/app_lab.py`) + hardened control (`lab/app_control.py`)
- Benchmark harness with `bench/planted.json` + `bench/run.py`
- Example scope file `lab/sample-scope.yaml`

### Changed
- N/A (initial commit)

### Fixed
- N/A (initial commit)

### Removed
- N/A (initial commit)
