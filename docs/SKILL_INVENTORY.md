# VULNFORGE — Skill Inventory & Coverage Map

**Source:** `~/.claude/skills` (85 skill directories) + `~/.local/share/kilo/worktree-pool/stump-jam/skills/` (11 additional from previous Kilo session). No `skills.paths` override in `opencode.json`. All canonical paths checked: `.config/opencode/skills`, `.opencode/skills`, `.claude/skills`, `.agents/skills` — only `.claude/skills` has content.

## Classification into Capability Domains

| Domain | Skills |
|---|---|
| **Recon / Asset Discovery** | web2-recon, offensive-osint, osint-methodology, recon-scope-triage, regression-hunting |
| **Web/Application Vulns** | hunt-xss, hunt-sqli, hunt-ssti, hunt-ssrf, hunt-lfi, hunt-xxe, hunt-nosqli, hunt-deserialization, hunt-rce, hunt-file-upload, hunt-http-smuggling, hunt-host-header, hunt-cache-poison, hunt-clickjacking, hunt-csrf, hunt-open-redirect, hunt-html-injection, hunt-exceptional-conditions, hunt-dom, hunt-websocket, hunt-grpc |
| **Auth / Session** | hunt-ato, hunt-auth-bypass, hunt-mfa-bypass, hunt-session, hunt-brute-force, hunt-forgot-password, hunt-captcha-bypass, hunt-jwt-crypto, hunt-saml, hunt-oauth, hunt-ldap, hunt-ntlm-info |
| **API / GraphQL** | hunt-api-misconfig, hunt-graphql, hunt-fintech-graphql, hunt-shadow-api, hunt-spa-api, hunt-source-leak |
| **Business Logic** | hunt-business-logic, hunt-race-condition |
| **Cloud / Infra** | hunt-cloud-misconfig, hunt-k8s, hunt-cicd, supply-chain-attack-recon, cloud-iam-deep |
| **Mobile** | apk-redteam-pipeline, ios-redteam-pipeline |
| **Enterprise SSO / VPN / VMware** | enterprise-vpn-attack, m365-entra-attack, okta-attack, vmware-vcenter-attack, hunt-sharepoint, hunt-aspnet, hunt-laravel, hunt-nodejs, hunt-nextjs, hunt-springboot, hunt-aspnet |
| **LLM / AI Security** | hunt-llm-ai, hunt-rag-vector |
| **Methodology / Process** | bug-bounty, bb-methodology, redteam-mindset, mid-engagement-ir-detection, exploit-completion |
| **Reporting** | report-writing, bugcrowd-reporting, evidence-hygiene, redteam-report-template, triage-validation |
| **Tooling / Payloads** | security-arsenal, bb-local-toolkit |
| **Crypto / Token** | meme-coin-audit, web3-audit |
| **Subdomain Takeover / TLS / DNS** | hunt-subdomain, hunt-tls-network |

## Per-Skill Inventory (extracted assets & executability)

See table below. Column `executable` is:
- `full` — deterministic payloads/checklists can be fully automated as HTTP probes with validator gates.
- `partial` — some parts are automatable; other parts require human analysis or a reasoning step.
- `no` — pure methodology/process content with no directly executable code artifact.

### Recon & OSINT

| skill-id | extracts to engine | executable |
|---|---|---|
| `web2-recon` | subdomain enum (subfinder/httpsx), URL crawling (katana/gau), JS endpoint extraction | partial |
| `offensive-osint` | asset graph construction, breach correlation queries, certificate transparency dorks | partial |
| `osint-methodology` | threat actor attribution checklist, chronolocation method | no |
| `recon-scope-triage` | false-positive triage workflow (namespace-collision filter) | no |
| `regression-hunting` | cbh diff engine for surface change detection | partial |
| `hunt-source-leak` | source map (.js.map) parsing, secret extraction heuristics, robots/security.txt patterns | full |
| `hunt-shadow-api` | OpenAPI/Swagger version inventory & behavioral diff | partial |
| `hunt-spa-api` | SPA JS bundle → backend route mapping | full |

### Web / App Vulnerabilities

| skill-id | extracts to engine | executable |
|---|---|---|
| `hunt-xss` | payload table (reflected/DOM/Stored contexts), context awareness rules | full |
| `hunt-sqli` | boolean/time/error-based probe families, modern ORM-specific variants | full |
| `hunt-ssti` | Jinja2/Twig/Freemarker template eval markers (`{{7*7}}`) | full |
| `hunt-ssrf` | OOB callback pattern, AWS/GCP/Azure metadata endpoints, gopher protocol variants | full |
| `hunt-lfi` | `/etc/passwd` read markers, PHP wrapper chains (`php://filter`), log poisoning RCE chain | full |
| `hunt-xxe` | XXE-to-LFI/SSRF/RCE tables, DTD callback proof | full |
| `hunt-nosqli` | MongoDB `$where`/$regex operator injection payloads | full |
| `hunt-deserialization` | ysoserial gadget chain selection per framework (Java/PHP/.NET/Ruby) | partial |
| `hunt-rce` | broad RCE taxonomy; specific chains per platform (deser, SSTI, command injection) | partial |
| `hunt-file-upload` | polyglot upload bypass table (double-ext, magic bytes spoof, null byte), SVG/HTML XSS in uploads | full |
| `hunt-http-smuggling` | CL.TE/TE.CL/H2.CL/H2.TE detection matrix, time-delay confirmation technique | partial |
| `hunt-host-header` | password-reset poisoning, OAuth issuer poisoning, cache poisoning via unkeyed host | full |
| `hunt-cache-poison` | X-Forwarded-Host injection, GCS/cloud CDN cache keys, headless-browser PDF SSRF chain | full |
| `hunt-clickjacking` | missing X-Frame-Options/CSP frame-ancestors detection, iframe embed proof-of-concept | full |
| `hunt-csrf` | SameSite=Lax sibling-subdomain bypass, JSON-text/plain CSRF, CSRF token omission detection | full |
| `hunt-open-redirect` | URL-parameter manipulation, JS redirect, meta-refresh family of open redirects | full |
| `hunt-html-injection` | raw HTML injection detection (escalation trigger to XSS if script execution possible) | full |
| `hunt-exceptional-conditions` | verbose stack traces from malformed input, internal path/library version disclosure | full |
| `hunt-dom` | DOM Clobbering globals overwrite, postMessage origin checks, CSS injection exfil, service worker abuse | partial |
| `hunt-websocket` | CSWSH Origin validation gap, message tampering, socket.io namespace auth bypass | partial |
| `hunt-grpc` | reflection enabled, missing auth on internal endpoints, plaintext-over-HTTP/2, H2 Rapid Reset DoS | partial |
| `hunt-aspnet` | ViewState deserialization, machineKey recovery, trace.axd exposure, dual-parser MAC-bypass | partial |
| `hunt-laravel` | debug mode leak, Ignition RCE (CVE-2021-3129), signed URL manipulation | partial |
| `hunt-nodejs` | prototype pollution via lodash.merge, Express trust proxy misconfig, child_process injection, EJS/Pug/Handlebars SSTI | full |
| `hunt-nextjs` | Server Actions arbitrary func exec, Middleware auth bypass via static asset paths, ISR cache poisoning, Image Optimization SSRF | partial |
| `hunt-springboot` | Actuator endpoints heapdump/env/loggers, Spring4Shell (CVE-2022-22965), SpEL injection RCE | partial |
| `hunt-sharepoint` | anonymous SOAP login bypass (Authentication.asmx), ToolShell CVE-2025-53770, SafeControl enumeration | partial |
| `hunt-ldap` | LDAP injection auth bypass, char-by-char attribute exfiltration, XPath injection | partial |
| `hunt-ntlm-info` | NTLM Type-2 challenge capture → NetBIOS domain/forest disclosure from anonymous access | partial |

### Auth / Session

| skill-id | extracts to engine | executable |
|---|---|---|
| `hunt-ato` | 9-path ATO taxonomy + chaining matrix; requires multi-role differential testing | partial |
| `hunt-auth-bypass` | SAML XSW/comment-injection/signature-stripping, JWT alg confusion (HS256/RS256), partner-portal cross-IdP reuse | partial |
| `hunt-mfa-bypass` | MFA-not-enforced-on-sensitive-endpoints, OTP brute force at 10^6 keyspace, recovery-code dump | partial |
| `hunt-session` | fixation, insufficient invalidation, predictable IDs, refresh-token reuse detection | full |
| `hunt-brute-force` | rate-limit weakness detection, silent shadow-throttle vs hard lockout classification, IP rotation via X-Forwarded-For | partial |
| `hunt-forgot-password` | reset-token exposed in API response body, token not invalidated after use, no-expiry/reuse | full |
| `hunt-captcha-bypass` | CAPTCHA omitted/field-removed test, replay single-use token, audio CAPTCHA trivial solve | partial |
| `hunt-jwt-crypto` | alg:none signature stripping, RS256→HS256 key confusion, kid/jku header injection | full |
| `hunt-saml` | XML Signature Wrapping (XSW), comment injection in NameID, signature stripping attacks | partial |
| `hunt-oauth` | redirect_uri open redirect + auth code theft chain, state parameter omission, PKCE bypass | partial |
| `hunt-idor` | multi-role differential testing workflow — core IDOR detector; engine already uses this pattern | full |
| `hunt-business-logic` | coupon race stacking, negative-quantity price tampering, decimal overflow, archived-price swap TOCTOU | partial |
| `hunt-race-condition` | coupon double-redemption, gift-card double-spend, MFA-OTP-validate race, idempotency-key bypass | partial |

### API / GraphQL

| skill-id | extracts to engine | executable |
|---|---|---|
| `hunt-api-misconfig` | mass assignment (`is_admin:true`), prototype pollution via Object.assign, HTTP verb tampering | full |
| `hunt-graphql` | node() GID integer overflow IDOR, mutation IDOR on AI features, cross-tenant IDOR, query-cost DoS | partial |
| `hunt-fintech-graphql` | money-movement mutation probing (transfer/redeem/withdraw), ledger/balance IDOR, idempotency-key double-spend | partial |
| `hunt-shadow-api` | API version history enum (v1/v2/beta/legacy), Swagger spec behavior diff over time | partial |
| `hunt-spa-api` | SPA JS → backend route fingerprinting + auth middleware gap detection | full |

### Cloud / Infra

| skill-id | extracts to engine | executable |
|---|---|---|
| `hunt-cloud-misconfig` | public S3 buckets, permissive bucket policy PutObjectAcl, exposed CloudFront/Lambda URL, IMDS SSRF via leaked creds | full |
| `hunt-k8s` | API server anon access, kubelet 10250 exec (SPDY/WebSocket), etcd 2379 unauth, dashboard skip-login, SA token abuse | partial |
| `hunt-cicd` | GitHub Actions workflow injection, Jenkins console RCE (CVE-2024-23897), Terraform state leakage | partial |
| `supply-chain-attack-recon` | package namespace squatting candidates, dependency confusion vectors, container registry exposure, SBOM mining | partial |
| `cloud-iam-deep` | IAM privilege escalation matrices (AWS 24+ patterns, Azure 8+, GCP 6+), Cognito unauth role chain | partial |
| `enterprise-vpn-attack` | SSL VPN version fingerprinting, CVE matrix 2018-2026 (AnyConnect, FortiGate, GlobalProtect, Ivanti), config disclosure | partial |
| `vmware-vcenter-attack` | vCenter CVE chain (CVE-2021-21972 → CVE-2023-34048), default creds, SSO config disclosure | partial |
| `m365-entra-attack` | ROPC spray + CA bypass exploration, user enumeration vectors, Smart Lockout math | partial |
| `okta-attack` | Okta tenant discovery, push fatigue, SMS bypass, FastPass abuse | partial |

### Mobile

| skill-id | extracts to engine | executable |
|---|---|---|
| `apk-redteam-pipeline` | APK acquisition fallback chain, JADX decompilation, Frida instrumentation templates, hardcoded secret extraction | partial |
| `ios-redteam-pipeline` | IPA extraction, entitlements+Info.plist reading, ATS+pinning bypass (SSL Kill Switch 2), URL scheme hijack | partial |

### LLM / AI

| skill-id | extracts to engine | executable |
|---|---|---|
| `hunt-llm-ai` | direct/indirect prompt injection, ASCII smuggling (U+E0000 range), tool-use exfiltration, system-prompt extraction | partial |
| `hunt-rag-vector` | corpus poisoning, cross-tenant vector DB IDOR (Pinecone/Weaviate/Chroma/Milvus/Qdrant/pgvector) | partial |

### Methodology / Reporting

| skill-id | extracts to engine | executable |
|---|---|---|
| `bug-bounty` | end-to-end hunting workflow (recon → validate → report); orchestrator skill — not directly automated | no |
| `bb-methodology` | 5-phase non-linear workflow orchestrator with critical thinking framework | no |
| `redteam-mindset` | conservative-default correction discipline; mindset shift guidance | no |
| `mid-engagement-ir-detection` | SOC patch detection during engagement, baseline timing shift observation | no |
| `exploit-completion` | follow-every-redirect, expected-outcome diffing, N-failure approach-change rule | full |
| `report-writing` | H1/Bugcrowd report template, CVSS 3.1 quick reference, title formula, impact-first writing guide | partial |
| `bugcrowd-reporting` | VRT category search-and-fallback strategy, OOS-clause rebuttal paragraph, chained-finding cross-ref | partial |
| `evidence-hygiene` | cookie redaction protocol, HAR sanitization jq filters, PII black-bar discipline | partial |
| `redteam-report-template` | client-facing DOCX/MD deliverable format for enterprise engagements | partial |
| `triage-validation` | 7-Question Gate, always-rejected list, conditionally-valid-with-chain table, pre-submit gates | partial |
| `security-arsenal` | payload lists, bypass tables, gf pattern names, always-rejected / what-not-to-submit table | full |

### Crypto / Blockchain

| skill-id | extracts to engine | executable |
|---|---|---|
| `web3-audit` | DeFi bug class grep patterns (reentrancy, oracle, accounting desync), Foundry PoC template | partial |
| `meme-coin-audit` | rug pull detection (honeypot, hidden mint, LP lock bypass), SPL token authority flags | partial |

### Bonus: Additional Kilo-worktree skills

| skill-id | derives from | executable |
|---|---|---|
| `scopesentry` | scope enforcement / boundary validation | partial |
| `api-security` | generic API security testing checklist | partial |
| `api-recon` | API surface mapping workflow | partial |
| `bbot-recon` | bbot integration for passive/subdomain recon | partial |
| `codeaudit` | source-level security audit methodology | partial |
| `edr-bypass-re` | EDR evasion research (not included in engine — out of scope) | no |
| `patch-diff` | CVE patch-diffing to find regressions | partial |
| `php2shell` | PHP shell upload playbook (destructive — blocked by safe_mode) | no |
| `playwright-cli` | browser automation for UI-level testing | partial |
| `rea` | risk evaluation assessment | no |
| `third-party-code-review` | TPCRA methodology for vendor components | no |
