# VULNFORGE Architecture

## Pipeline Overview

```
scope.yaml
    ↓
[Scope Guard] ──► all outbound HTTP MUST pass through here
    ↓
[Asset Discovery] ──► crawl + parameter extraction (+ source-audit branch for --profile source)
    ↓
[Mutation Engine] ──► per-class payload generator (deterministic; destructive opts-out via flag)
    ↓
[Transport Layer] ──► rate-limited httpx AsyncClient, request budget, backoff on 429/5xx
    ↓
[Evidence Store] ──► req/resp JSONL per probe, keyed by fingerprint
    ↓
[Validator Pipeline] ──► one validator per vuln class with strict boolean gate
    ↓
[Dedup Engine] ──► SQLite index on dedup hash; skips known candidates/findings on --resume
    ↓
[Reasoner Interface] ──► optional LLM reasoning step; result ALWAYS followed by deterministic validator
    ↓
[Report Writer] ──► HackerOne/Bugcrowd-style Markdown + findings.jsonl + coverage.md
```

Two tiers of execution exist throughout:
- **DETERMINISTIC**: payload generation, HTTP transport, validators, dedup, scope guard — all pure functions with no LLM dependency.
- **REASONING**: business-logic chain suggestions, novel mutation selection for complex targets — invoked via `reasoner.py` interface, must return a JSON contract object with hypothesis/rationale/suggested_mutations, and every suggested mutation still passes through a validator before promotion.

## Module Map

| module | file | role |
|---|---|---|
| CLI entry | `vulf/__main__.py` | typer app exposing `run`, `replay`, `diff` commands |
| Models | `vulf/models.py` | ScopeConfig, Finding, Candidate, EvidenceRef pydantic schemas |
| Scope guard | `vulf/scope_guard.py` | single chokepoint rejecting out-of-scope hosts; logs every rejection |
| Transport | `vulf/transport.py` | rate-limited async httpx client, evidence capture per probe |
| Mutation gen | `vulf/mutations.py` | deterministic candidate payload generators per vuln class |
| Validators | `vulf/validators.py` | per-class boolean-gate validators; returns Finding or None |
| Dedup store | `vulf/dedup.py` | SQLite-backed seen-hash tracker for resume-safe reruns |
| Reasoner | `vulf/reasoner.py` | pluggable LLM reasoning interface with strict JSON contract |
| Evidence store | `vulf/evidence.py` | JSONL persistence for baseline/mutated probe pairs |
| Crawler | `vulf/crawler.py` | depth-bounded URL discovery with static-extension exclusion |
| Report writer | `vulf/report_writer.py` | HackTheBox/Bugcrowd-style markdown report generation |
| Secret redact | `vulf/_secret_redact.py` | tokens/keys/passwords redaction before logging/writing |
| Engine | `vulf/engine.py` | orchestrates the pipeline above; writes run artifacts |

## Output Layout (per run dir `runs/<ts>/`)

```
findings.jsonl          ← verified findings, one JSON per line
candidates.jsonl        ← unverified candidates with notes
evidence/<fp>_<label>.jsonl   ← req/resp snapshots for every probe
report.md               ← HackTheBox-style narrative report
coverage.md             ← per-class count + endpoints scanned
run.log                 ← human-readable log summary
requests.count          ← total outbound requests counter
state.db                ← SQLite dedup state (consumed internally)
```

## Finding Schema (see `models.Finding`)

| field | type | meaning |
|---|---|---|
| id | str (hex) | stable unique ID |
| title | str | short human-readable name |
| class_name | str | lowercase vuln class (matches `validators.VALIDATORS` key) |
| cwe | int | CWE ID |
| severity | str | Critical/High/Medium/Low/Info |
| confidence | int 0-100 | weighted composite of signals |
| host, endpoint, method, param | str | reproducible addressing |
| roles | list[str] | which auth roles were involved |
| request | str | exact HTTP request URI (redacted) |
| response_snippet | str | first 800 chars of response body (redacted) |
| evidence_files | list[EvidenceRef] | disk paths to raw req/resp pairs |
| reproduction_cmd | str | standalone command anyone can copy-paste-run |
| impact | str | plain-language impact statement |
| remediation | str | actionable fix recommendation |
| skills_used | list[str] | skill ids that informed this finding |
| validator | str | validator function name used |
| timestamp | float | ISO epoch |

## Non-Negotiable Principles

1. Every finding has raw evidence on disk (req + resp). No evidence = no finding.
2. Unverified candidates live in `candidates.jsonl`, never promoted to `findings.jsonl` without passing their validator's boolean gate.
3. Outbound requests never exceed the scope guard's consent — scope violations are logged and rejected before the transport layer is touched.
4. Evidence files and reports redact secrets (JWTs, bearer tokens, cookies, API keys) before being written.
5. `--destructive` flag controls whether DROP/DELETE payloads are emitted; safe_mode defaults block them.
6. Validators are deterministic booleans. If an LLM reasoner suggests a new mutation path, it STILL passes through the matching class validator before promotion.

## Decisions Log (see docs/DECISIONS.md for detailed rationale)

- Chose synchronous crawler for initial prototype; async later when throughput becomes a bottleneck.
- Rate limiter implemented as asyncio Semaphore + sliding-window token bucket rather than a library dependency to keep footprint minimal.
- Plaintext YAML for scope.yaml instead of JSON — easier for humans to edit in the field.
- Evidence stored as individual JSONL files (one per probe) rather than monolithic archive so replay is trivial.
