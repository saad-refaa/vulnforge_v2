# VULNFORGE

**Evidence-first CLI vulnerability discovery engine.** Findings are only promoted to `findings.jsonl` when raw request/response evidence exists on disk and a deterministic validator confirms the signal. No scanner noise — if you can't store the evidence, the finding isn't reported.

## Installation

```bash
git clone https://github.com/<you>/vulnforge.git
cd vulnforge
python -m venv .venv && .venv/Scripts/activate
pip install -e ".[dev]"
```

Verify:

```bash
vulf --help
pytest tests/ -q
```

## Quick Start

Create a `scope.yaml`:

```yaml
target: https://target.example.com
in_scope:
  - pattern: "domain:example.com"
out_of_scope:
  - pattern: "domain:legacy.example.com"
auth:
  name: user_a
  cookie: "session=<your-session>"
rate_limit:
  requests_per_second: 5.0
  burst: 20
safe_mode: true
max_requests: 3000
```

Run a scan:

```bash
vulf run \
  --target https://target.example.com \
  --profile web \
  --scope scope.yaml \
  --skills all \
  --out ./runs \
  --resume            # optional: pick up where a previous run left off
```

Outputs land in `runs/<ISO-timestamp>/`:

| file | meaning |
|---|---|
| `findings.jsonl` | verified findings with evidence file paths + repro commands |
| `candidates.jsonl` | unverified signals awaiting human review |
| `evidence/*.jsonl` | raw req/resp pairs (one per probe) |
| `report.md` | HackerOne/Bugcrowd-style report |
| `coverage.md` | per-class counts |
| `requests.count` | total outbound HTTP requests sent |
| `run.log` | short human-readable summary |

## Profiles

| `--profile` | focus |
|---|---|
| `web` | XSS, open redirect, host header, CSRF, cache poisoning |
| `api` | SQLi, SSTI, IDOR, XXE, NoSQLi |
| `mobile` | APK static hints (requires jadx/frida installed separately) |
| `cloud` | SSRF, cloud misconfig surface mapping |
| `source` | source-audit path (expects `--target` to be a local repo or git URL) |

## CLI reference

```
vulf run --target <url> --profile <web|api|mobile|cloud|source> \
         --scope scope.yaml --skills all --out ./runs [--resume] [--destructive]
vulf replay --evidence-file <path.jsonl>
vulf diff --a baseline.jsonl --b mutated.jsonl
```

Flags:
- `--resume / -r` — resume previous run from the latest `state.db` (dedup stays active).
- `--destructive` — allow DROP/DELETE payloads (dangerous; not recommended against production).
- `--max-req N` — hard request budget cap.

## Adding a new vulnerability class module

Each new class needs two things:

1. **Mutation generator** in `vulf/mutations.py`: add a branch returning candidate mutations (payload, optional extra_headers).
2. **Validator** in `vulf/validators.py`: a function `validate_<class>(result: ProbeResult) -> Finding | None`. Must return a `Finding` iff evidence confirms it; otherwise `None`. Register it in `VALIDATORS`.
3. **Unit test** in `tests/test_<class>.py` using recorded fixtures.
4. **Lab proof** in `bench/planted.json` (for regression safety).

Then run `vulf run --profile ...` and confirm the new finding appears with raw evidence on disk.

## Honest Limitations

This is a strong MVP. Known constraints that **will not be fixed in v0.1**:

1. **Browser-dependent vulnerabilities missing.** DOM XSS, service-worker abuse, postMessage hijack, client-side template injection require a real browser context. Engine uses headless-like httpx probes only.
2. **Authenticated flows beyond single-role cookies/tokens are not yet modeled.** Multi-step login sequences, OAuth consent flows, MFA challenges need form-filling state machines not built today.
3. **No integration with external tools by default.** Subfinder/subjs/sqlmap/ffuf are referenced but not invoked; the engine is self-contained with its own lightweight crawler and mutation layer. Add wrappers as needed.
4. **Business-logic testing is heuristic-only.** Coupon stacking, negative quantity pricing, archived-price swaps are detected via candidate patterns but cannot simulate financial-state transitions without a connected backend. Reasoner integration is planned.
5. **Blind/OOB validators require an external callback target** (e.g. Burp Collaborator). The SSRF validator currently gates on evidence files labelled `callback_received`; integrate a collaborator API in a future slice.
6. **False positives still exist.** Validators use deterministic markers but edge-case noise (e.g., application errors containing keyword substrings) can slip through. Always review `report.md` with the raw evidence files before submission.

## Benchmarks (local lab)

See `docs/LAB_RESULTS.md` after running `python bench/run.py` against the included Flask lab. Target recall >= 0.8 on planted vulns with zero findings on the control app.
# vulnforge_v2
# vulnforge_v2
