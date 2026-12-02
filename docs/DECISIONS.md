# Decision Log

Decisions made during VULNFORGE v0.1 build. Each entry records the choice, rationale, and date.

## 2026-12-02

### D1 — Single-chokpoint scope guard over every request
**Choice:** Every outbound request passes through `scope_guard.check_scope()` before reaching the transport layer. Violations raise `OutOfScopeError` and are logged.
**Why:** Prevents accidental scanning of out-of-scope targets even when crawlers follow links outside scope.
**Alternatives rejected:** Post-hoc filtering (too late — request already fired); per-request caller responsibility (leaky abstraction).

### D2 — Evidence-first findings policy (non-negotiable principle)
**Choice:** A finding lives in `findings.jsonl` only if there are raw req/resp JSONL files on disk AND a validator returned non-None. Candidates go to `candidates.jsonl`.
**Why:** Eliminates scanner noise. Human reviewers always have something concrete to validate.
**Alternatives rejected:** Summary-only reports (useless for triage). Fuzzy-confidence thresholds (encourage false positives).

### D3 — Plaintext YAML for scope.yaml
**Choice:** Scope config is a `.yaml` file parsed by PyYAML.
**Why:** Easier for humans to hand-edit than JSON. Comments allowed. Schema validated by Pydantic.
**Alternatives rejected:** TOML (no multiline string support); env vars (hard to version-control); JSON (no comments).

### D4 — Deterministic validators gate ALL findings including reasoner suggestions
**Choice:** Even when the LLM reasoner proposes a novel mutation path, the result must pass through the same deterministic class validator before promotion.
**Why:** LLM hallucinations are frequent. Deterministic boolean gates provide the ground truth check.
**Alternatives rejected:** Trust-reasoner output directly (unsafe). Require human sign-off for every finding (blocks automation).

### D5 — Safe mode default blocks destructive payloads
**Choice:** By default DROP/DELETE/PUT on business data are excluded. `--destructive` flag opt-in required.
**Why:** Legal/contractual boundaries for authorized engagements; prevents accidental data loss in prod.
**Alternatives rejected:** Always safe (misses real RCE proofs). Always dangerous (legal liability).

### D6 — Rate limiter implemented as asyncio Semaphore + sliding window
**Choice:** Custom `RateLimiter` class using token bucket logic rather than pulling in a library.
**Why:** Keeps dependency count low; fully auditable; works cross-platform (Windows-friendly).
**Alternatives rejected:** `aiolimiter` or `slowapi` (extra dep, less transparent).

### D7 — Modular skill ingestion instead of hard-coding every CVE
**Choice:** Map each installed Claude skill to the VULNFORGE module that consumes its advice, then document status in `SKILL_COVERAGE.md`. Skills inform payloads/checklists but don't execute directly.
**Why:** Avoids duplicating skill instructions verbatim; keeps engine lean; skills act as living knowledge base that can be updated independently.
**Alternatives rejected:** Inline all skill content into code (brittle, unmaintainable). Ignore skills entirely (wastes accumulated expertise).

### D8 — No browser-based testing in MVP
**Choice:** All tests use httpx async client, no Puppeteer/Selenium integration.
**Why:** Headless-browser setup adds complexity (drivers, dependencies); many modern vulns (DOM XSS, service worker hijack) would require significant infrastructure.
**Alternatives rejected:** Full browser automation suite (heavy deps, slower runs). Hybrid approach where some validators spawn a temporary browser tab (added to roadmap).

### D9 — Plaintext JSONL for evidence files vs compressed archives
**Choice:** Each probe writes one plain-text JSONL file under `evidence/<fp>_<label>.jsonl`.
**Why:** Easy to grep, diff, and replay manually. `jq` and standard tools work out of the box. Human reviewers can inspect without special software.
**Alternatives rejected:** TAR/GZIP bundles (need extraction step). SQLite blobs (harder to diff). Parquet (overkill).
