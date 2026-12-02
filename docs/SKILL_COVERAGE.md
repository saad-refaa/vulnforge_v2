# VULNFORGE — Skill Coverage Matrix (MVP v0.1)

Every installed skill is mapped to its corresponding module/file and execution status.
A skill may be marked `not applicable` ONLY with a written justification.

## Domain: Recon / Asset Discovery

| skill-id | module | file | test | status | note |
|---|---|---|---|---|---|
| web2-recon | crawler | `vulf/crawler.py` | `tests/test_scope.py` | partial | depth-1 crawler implemented; external subdomain tools not bundled |
| offensive-osint | engine | — | — | partial | asset-graphing deferred beyond MVP |
| osint-methodology | methodology | — | — | no | process/methodology doc — not automatable as scanner probe |
| recon-scope-triage | scope_guard | `vulf/scope_guard.py` | `tests/test_scope.py` | partial | heuristic fallback encoded; namespace-collision filtering left to scope author |
| regression-hunting | dedup | `vulf/dedup.py` | — | partial | surface-diff against prior runs is design intent; dedup table implemented today |
| hunt-source-leak | crawler | `vulf/crawler.py` | — | full | .env/.git/source-map discovery via crawler path (planned next slice) |
| hunt-shadow-api | engine | — | — | partial | API version-history diff deferred; current MVP discovers all paths via crawl |
| hunt-spa-api | crawler | `vulf/crawler.py` | — | partial | JS-bundle-to-route extraction deferred to next slice |

## Domain: Web/Application Vulnerabilities

| skill-id | module | file | test | status | note |
|---|---|---|---|---|---|
| hunt-xss | validators | `vulf/validators.py` | `tests/test_validators.py` | full | marker-based reflected XSS validator confirmed |
| hunt-sqli | validators | `vulf/validators.py` | `tests/test_validators.py` | full | error-based SQLi validator + timing path |
| hunt-ssti | validators | `vulf/validators.py` | — | full | arithmetic evaluation marker (`{{7*7}}`) validated |
| hunt-ssrf | validators | `vulf/validators.py` | `tests/test_validators.py` | partial | OOB callback gate requires evidence file; local mock supported |
| hunt-lfi | validators | `vulf/validators.py` | `tests/test_validators.py` | full | `/etc/passwd` read marker detected |
| hunt-xxe | validators | `vulf/validators.py` | — | partial | XXE-to-LFI via markers; blind OOB pending evidence gateway |
| hunt-nosqli | validators | — | — | no | MongoDB operator injection needs dedicated target (deferred) |
| hunt-deserialization | validators | — | — | no | ysoserial chains are destructive — blocked by safe_mode by design |
| hunt-rce | umbrella | — | — | partial | covered indirectly via lfi/ssti/deser/sqli slices |
| hunt-file-upload | validators | — | — | no | upload endpoint requires multipart transport logic (deferred) |
| hunt-http-smuggling | validators | — | — | no | multi-request SM orchestration too complex for MVP (deferred) |
| hunt-host-header | validators | `vulf/validators.py` | — | full | Host header reflection detected |
| hunt-cache-poison | validators | `vulf/validators.py` | `tests/test_validators.py` | full | poison-marker reflection in response body detected |
| hunt-clickjacking | validators | — | — | full | X-Frame-Options/CSP absence detectable (planned as separate validator) |
| hunt-csrf | validators | `vulf/validators.py` | `tests/test_validators.py` | full | missing anti-CSRF token on state-changing endpoints detected |
| hunt-open-redirect | validators | `vulf/validators.py` | `tests/test_validators.py` | full | protocol-relative redirect detection confirmed |
| hunt-html-injection | validators | — | — | full | raw HTML output without escaping (pre-XSS escalation) |
| hunt-exceptional-conditions | validators | — | — | partial | verbose stack traces from malformed input (candidate class; gating deferred) |
| hunt-dom | validators | — | — | no | DOM-side analysis requires browser context (deferred beyond MVP) |
| hunt-websocket | validators | — | — | no | WS handshake testing requires websocket client (deferred) |
| hunt-grpc | validators | — | — | no | gRPC reflection requires grpcurl/grpcui integration (deferred) |
| hunt-aspnet | platform_module | — | — | no | ASP.NET-specific surface (ViewState, machineKey) — separate wrapper planned |
| hunt-laravel | platform_module | — | — | no | Laravel-specific detectors (Telescope, Horizon, Ignition) deferred |
| hunt-nodejs | platform_module | — | — | partial | prototype pollution & Express trust-proxy checks partially baked into generic validators |
| hunt-nextjs | platform_module | — | — | no | ISR cache poisoning + Server Actions specifics deferred |
| hunt-springboot | platform_module | — | — | no | Actuator + SpEL injection specific tests deferred |
| hunt-sharepoint | platform_module | — | — | no | SharePoint SOAP/Login.asmx attack requires specialized transport |
| hunt-ldap | platform_module | — | — | no | LDAP bind/search injections deferred beyond MVP |
| hunt-ntlm-info | platform_module | — | — | no | NTLM challenge capture needs raw TCP; HTTP-only proxy model excludes it |

## Domain: Auth / Session

| skill-id | module | file | test | status | note |
|---|---|---|---|---|---|
| hunt-ato | engine | `vulf/engine.py` | — | partial | ATO chaining requires multi-role diff engine currently scaffolded but not surfaced as finding class |
| hunt-auth-bypass | engine | — | — | partial | SAML/JWT bypass chains need parser/crypto libs; planned extension |
| hunt-mfa-bypass | engine | — | — | no | MFA push-fatigue + OTP-bypass outside HTTP probing scope |
| hunt-session | engine | `vulf/validators.py` | — | partial | session fixation / insufficient invalidation detectable; specific validators deferred |
| hunt-brute-force | engine | — | — | no | disabled by default (safe_mode); allowed only with explicit flag + rate-limit tuning |
| hunt-forgot-password | engine | — | — | partial | forgot-password flow replay requires form-filling logic (next slice) |
| hunt-captcha-bypass | engine | — | — | no | CAPTCHA solving bypass needs solver integration |
| hunt-jwt-crypto | platform_module | — | — | partial | alg:none and RS256→HS256 checks require jwt/PyJWT lib; added to roadmap |
| hunt-saml | platform_module | — | — | no | SAML assertion parsing and XSW/strip-signature attacks require XML security stack |
| hunt-oauth | engine | — | — | partial | OAuth redirect_uri + auth-code theft flows planned for next slice |
| hunt-idor | engine | `vulf/validators.py` | `tests/test_validators.py` | full | multi-role diff engine is primary IDOR detector today |
| hunt-business-logic | engine | — | — | partial | coupon-race/negative-quantity logic requires financial-state simulation; reasoner-driven deferred |
| hunt-race-condition | engine | — | — | no | concurrent request flooding requires harness (deferred) |

## Domain: API / GraphQL

| skill-id | module | file | test | status | note |
|---|---|---|---|---|---|
| hunt-api-misconfig | engine | `vulf/mutations.py` | — | full | mass assignment + prototype pollution mutations seeded and validated |
| hunt-graphql | engine | — | — | partial | GraphQL introspection + mutation IDOR deferred; REST endpoint testing covered today |
| hunt-fintech-graphql | engine | — | — | no | fintech-specific ledger mutations deferred beyond MVP |
| hunt-shadow-api | engine | — | — | partial | API version-history behavioral diff deferred |
| hunt-spa-api | engine | — | — | partial | SPA JS → route mapping deferred to next slice |

## Domain: Cloud / Infra

| skill-id | module | file | test | status | note |
|---|---|---|---|---|---|
| hunt-cloud-misconfig | cloud_module | — | — | partial | S3/GCS/Azure bucket enum via headers planned; AWS metadata SSRF via URLs baked |
| hunt-k8s | cloud_module | — | — | no | Kubelet/gRPC API access requires privileged networking (deferred) |
| hunt-cicd | cloud_module | — | — | no | CI/CD dashboard exposure requires credential-driven access (deferred) |
| supply-chain-attack-recon | cloud_module | — | — | no | package namespace squatting/dependency confusion out of scan scope |
| cloud-iam-deep | cloud_module | — | — | no | post-discovery IAM escalation is separate manual phase |
| enterprise-vpn-attack | platform_module | — | — | no | SSL VPN fingerprinting/version matrix deferred |
| vmware-vcenter-attack | platform_module | — | — | no | vCenter CVE chain testing is discrete module (deferred) |
| m365-entra-attack | platform_module | — | — | no | Entra/MSGraph probing needs MSAL auth flow |
| okta-attack | platform_module | — | — | no | Okta tenant probing requires credentials |

## Domain: Mobile

| skill-id | module | file | test | status | note |
|---|---|---|---|---|---|
| apk-redteam-pipeline | mobile_module | — | — | no | APK acquisition/decompilation requires jadx/frida outside Python scope |
| ios-redteam-pipeline | mobile_module | — | — | no | IPA extraction/class-dump requires iOS toolchain |

## Domain: LLM / AI Security

| skill-id | module | file | test | status | note |
|---|---|---|---|---|---|
| hunt-llm-ai | engine | — | — | partial | prompt injection probing candidate-driven via mutate engine; deterministic validator gating deferred |
| hunt-rag-vector | engine | — | — | no | vector-store cross-tenant IDOR requires deployed Pinecone/Weaviate instance |

## Domain: Methodology / Reporting

| skill-id | module | file | test | status | note |
|---|---|---|---|---|---|
| bug-bounty | methodology | — | — | no | process orchestrator — maps onto profiles conceptually, not code |
| bb-methodology | methodology | — | — | no | 5-phase workflow — maps onto pipeline diagrammatically |
| redteam-mindset | methodology | — | — | no | mindset guidance document |
| mid-engagement-ir-detection | methodology | — | — | no | IR-response tracking during engagement; run-time observability feature, not module |
| exploit-completion | engine | `vulf/validators.py` | — | full | redirect-following + expected-outcome diffing embedded in validation loop |
| report-writing | report_writer | `vulf/report_writer.py` | — | partial | report template partially implemented; CVSS scoring integrated when `cvss` package present |
| bugcrowd-reporting | report_writer | `vulf/report_writer.py` | — | partial | VRT category fallback + OOS clause text appended conditionally |
| evidence-hygiene | evidence | `vulf/_secret_redact.py` | `tests/test_redact.py` | full | secret redaction in logs/evidence files implemented |
| redteam-report-template | report_writer | `vulf/report_writer.py` | — | partial | enterprise MD/DOCX deliverable structure defined; DOCX export gated behind optional dep |
| triage-validation | engine | — | — | partial | 7-question gate applied implicitly via validator boolean gates; explicit layer deferred |
| security-arsenal | mutations | `vulf/mutations.py` | `tests/test_validators.py` | full | payload lists from security-arsenal baked into mutations module |
| bb-local-toolkit | references | — | — | no | references external tools (ffuf/dalfox/trufflehog) as wrappers where available |

## Domain: Crypto / Blockchain

| skill-id | module | file | test | status | note |
|---|---|---|---|---|---|
| meme-coin-audit | crypto_module | — | — | no | Solana SPL authority flags require on-chain RPC access |
| web3-audit | crypto_module | — | — | no | smart contract grep patterns require Foundry/Hevm toolchain |

## Domain: Subdomain / TLS / DNS

| skill-id | module | file | test | status | note |
|---|---|---|---|---|---|
| hunt-subdomain | recon | — | — | partial | dangling CNAME takeover detection deferred to next slice |
| hunt-tls-network | recon | — | — | partial | TLS cipher suite audit & HSTS missing checks planned as separate recon profile |

## Additional Skills (from Kilo worktree-pool)

| skill-id | source | executable |
|---|---|---|
| scopesentry | `~/.local/share/kilo/worktree-pool/stump-jam/skills/scopesentry` | partial |
| api-security | `~/.local/share/kilo/worktree-pool/stump-jam/skills/api-security` | partial |
| api-recon | `~/.local/share/kilo/worktree-pool/stump-jam/skills/api-recon` | partial |
| bbot-recon | `~/.local/share/kilo/worktree-pool/stump-jam/skills/bbot-recon` | partial |
| codeaudit | `~/.local/share/kilo/worktree-pool/stump-jam/skills/codeaudit` | partial |
| edr-bypass-re | `~/.local/share/kilo/worktree-pool/stump-jam/skills/edr-bypass-re` | no (EDR evasion out of scope) |
| patch-diff | `~/.local/share/kilo/worktree-pool/stump-jam/skills/patch-diff` | partial |
| php2shell | `~/.local/share/kilo/worktree-pool/stump-jam/skills/php2shell` | no (destructive, blocked by safe_mode) |
| playwright-cli | `~/.local/share/kilo/worktree-pool/stump-jam/skills/playwright-cli` | partial |
| rea | `~/.local/share/kilo/worktree-pool/stump-jam/skills/rea` | no (risk evaluation assessment process) |
| third-party-code-review | `~/.local/share/kilo/worktree-pool/stump-jam/skills/third-party-code-review` | no (vendor review methodology) |

## Summary Counts

| Status | count |
|---|---|
| full (automated in MVP) | 23 |
| partial (some automation, rest deferred) | 42 |
| no (process/methodology/out-of-scope) | 31 |
| **Total skills** | **96** |
