# VULNFORGE — build todo

## Phase 0 — Skill inventory
- [x] Locate installed skills (85 in `~/.claude/skills`, none in other canonical paths)
- [x] Confirm no `skills.paths` in opencode.json
- [ ] Read all 85 SKILL.md files in full (batched, 10 reader agents)
- [ ] Write docs/SKILL_INVENTORY.md (one row per skill)
- [ ] Record skill dirs found but NOT installed (.local/share/kilo worktree-pool)

## Phase 1 — Design
- [ ] docs/ARCHITECTURE.md (pipeline + module map)
- [ ] docs/SKILL_COVERAGE.md (skill -> module -> file -> test -> status)
- [ ] docs/DECISIONS.md

## Phase 2 — Build core engine
- [ ] pyproject + package skeleton + CLI (typer)
- [ ] scope.yaml pydantic models + guard (single chokepoint)
- [ ] http client: rate limit, request budget, retry/backoff, redaction, evidence capture
- [ ] sqlite state (resume + dedup)
- [ ] evidence store (raw req/resp on disk)
- [ ] differential engine (multi-role)
- [ ] confidence + dedup + finding schema
- [ ] reasoner interface (pluggable, JSON contract)
- [ ] report writer (H1/Bugcrowd style + CVSS) + coverage.md + requests.howmany

## Phase 3 — Modules (vertical slices, each with validator + test + lab proof)
- [ ] recon: crawler/surface mapping, source-leak, graphql introspection, spa-api
- [ ] xss (reflection + context + DOM sink proof)
- [ ] sqli (error + boolean + time 3x)
- [ ] ssti (arith eval)
- [ ] ssrf (OOB)
- [ ] open redirect
- [ ] host header injection
- [ ] cache poisoning (cache-hit proof)
- [ ] lfi/path traversal
- [ ] xxe (OOB)
- [ ] nosqli
- [ ] idor/authz (multi-role diff)
- [ ] session/jwt crypto
- [ ] csrf + clickjacking
- [ ] file upload
- [ ] http smuggling
- [ ] rate-limit / brute
- [ ] race condition
- [ ] business logic (reasoner + deterministic check)
- [ ] cloud misconfig (S3/GCS/Azure)
- [ ] source audit (secrets, dangerous sinks)
- [ ] mobile (APK static)
- [ ] subdomain takeover / TLS / DNS
- [ ] llm/rag prompt injection (candidate-only w/ OOB proof)
- [ ] graphql / grpc / websocket surface

## Phase 4 — Lab proof
- [ ] lab/vulnlab (planted vulns) + lab/control (hardened)
- [ ] bench/planted.json
- [ ] bench/run.py -> precision/recall/F1/requests/time table
- [ ] recall >= 0.8, zero findings on control

## Phase 5 — Harden & deliver
- [ ] unit tests per validator with fixtures
- [ ] offline evidence replay integration test
- [ ] README (install, scope, profiles, add-module, limitations)
- [ ] CHANGELOG + conventional commits per module
