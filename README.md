# Vulnix Skills

A standardized, verification-gated library of **84** security testing, red-team, and reconnaissance skills built for multi-agent execution.

Every skill enforces Vulnix's core anti-false-positive guarantee: **no vulnerability is reported as confirmed without passing concrete, class-specific verification (`System One`) and the `triage-validation` 7-Question Gate.**

---

## Architecture: 4-Agent Runtime Model

Each skill includes a structured `## Sub-Agent Mapping` section assigning responsibilities across Vulnix's four specialized agent roles:

| Role | Responsibility |
|---|---|
| **`recon-agent`** | Asset discovery, endpoint/JS/API enumeration, technology fingerprinting, and scope filtering (`scope.md`). |
| **`test-agent`** | Hypothesis-driven active testing, payload execution, and PoC construction per vulnerability class. |
| **`verification-agent`** | **System One** — executes class-specific proof criteria (OOB callbacks, two-account diffs, statistical sampling) and the mandatory [`triage-validation`](triage-validation/SKILL.md) 7-Question Gate. |
| **`report-agent`** | Packages verified findings into reproducible technical reports, executive summaries, or structured client deliverables. |

---

## Standard Skill Structure

Every `SKILL.md` follows a uniform schema:

1. **YAML Frontmatter** — narrow trigger `description` (plus `triggers` where applicable)
2. **`## Objective`** — clear scope and outcome of the skill
3. **`## When To Use`** — explicit inclusion and exclusion rules (`Do NOT use when...`)
4. **`## Workflow Steps`** — full operational methodology, payloads, and detection patterns
5. **`## Verification (System One)`** — concrete proof bar + mandatory `triage-validation` 7-Question Gate reference
6. **`## Boundaries`** — strict adherence to `scope.md`, rate limits, and non-destructive testing rules
7. **`## Sub-Agent Mapping`** — role assignments across `recon-agent`, `test-agent`, `verification-agent`, and `report-agent`
8. **`## Example Output`** — worked confirmed finding with reproduction steps and concrete evidence

---

## Skill Directory (84 Skills)

### Orchestration & Methodology (5)
- [`bb-methodology`](bb-methodology/SKILL.md) — 5-phase non-linear hunting methodology and Wide-vs-Deep routing
- [`bug-bounty`](bug-bounty/SKILL.md) — Master security testing orchestrator & local workstation tool/wordlist path resolver
- [`hunt-dispatch`](hunt-dispatch/SKILL.md) — Engagement mode confirmation & tech-stack skill-cluster dispatcher
- [`redteam-mindset`](redteam-mindset/SKILL.md) — Red-team operator discipline, data minimization, and 2-technique cross-validation
- [`security-arsenal`](security-arsenal/SKILL.md) — Multi-class payload, WAF bypass, wordlist, and triage reference library

### Reconnaissance, OSINT & Surface Discovery (10)
- [`web2-recon`](web2-recon/SKILL.md) — 7-stage external web2 recon pipeline (`subfinder`, `dnsx`, `httpx`, `katana`, JS secrets)
- [`offensive-osint`](offensive-osint/SKILL.md) — Operational OSINT probes, 48-pattern secret regexes, and read-only validators
- [`osint-methodology`](osint-methodology/SKILL.md) — 5-stage external OSINT framework, 29-type asset graph, and confidence upgrades
- [`recon-scope-triage`](recon-scope-triage/SKILL.md) — Scope filtering, namespace-collision cleanup, and soft-404 pruning
- [`regression-hunting`](regression-hunting/SKILL.md) — Deterministic snapshot diffing (`cbh diff`) for new surface and status regressions
- [`hunt-subdomain`](hunt-subdomain/SKILL.md) — Dangling DNS/CNAME discovery and subdomain takeover verification
- [`hunt-source-leak`](hunt-source-leak/SKILL.md) — Exposed `.git`, `.env`, sourcemaps, and backup archive discovery
- [`hunt-shadow-api`](hunt-shadow-api/SKILL.md) — Undocumented/deprecated API discovery from JS bundles, mobile binaries, and archives
- [`hunt-spa-api`](hunt-spa-api/SKILL.md) — SPA JS bundle harvesting and unauthenticated vs gated route mapping
- [`hunt-tls-network`](hunt-tls-network/SKILL.md) — Perimeter TLS/HSTS, DNS `AXFR`, email auth (`DMARC`/`SPF`), and mTLS header checks

### Web & API Vulnerability Hunting (29)
- [`hunt-api-misconfig`](hunt-api-misconfig/SKILL.md) — REST BFLA, mass assignment, verb tampering, and API version bypasses
- [`hunt-business-logic`](hunt-business-logic/SKILL.md) — Workflow step-skipping, negative values, rounding drift, and tier abuse
- [`hunt-cache-poison`](hunt-cache-poison/SKILL.md) — Unkeyed header/param cache poisoning and web cache deception
- [`hunt-clickjacking`](hunt-clickjacking/SKILL.md) — Frameable sensitive state-changing actions and frame-buster bypasses
- [`hunt-cors`](hunt-cors/SKILL.md) — Reflected, wildcard, and `null`-origin credentialed CORS exfiltration
- [`hunt-csrf`](hunt-csrf/SKILL.md) — CSRF token/SameSite/Origin validation bypasses on sensitive actions
- [`hunt-deserialization`](hunt-deserialization/SKILL.md) — Java, PHP, .NET, Python, and YAML unsafe deserialization
- [`hunt-dom`](hunt-dom/SKILL.md) — DOM XSS, client-side prototype pollution, `postMessage`, and DOM clobbering
- [`hunt-exceptional-conditions`](hunt-exceptional-conditions/SKILL.md) — Fail-open error handling and edge-input state bypasses
- [`hunt-file-upload`](hunt-file-upload/SKILL.md) — Extension/MIME bypasses, polyglots, SVG XSS, XXE, and ZipSlip
- [`hunt-fintech-graphql`](hunt-fintech-graphql/SKILL.md) — Ledger/wallet GraphQL IDOR, idempotency replay, precision drift, and KYC leaks
- [`hunt-graphql`](hunt-graphql/SKILL.md) — GraphQL introspection/field-suggestion, node IDOR, alias batching, and injections
- [`hunt-grpc`](hunt-grpc/SKILL.md) — gRPC reflection, `.proto` extraction, and RPC authorization/injection testing
- [`hunt-host-header`](hunt-host-header/SKILL.md) — Host/`X-Forwarded-Host` reset poisoning, cache poisoning, and vhost routing bypasses
- [`hunt-html-injection`](hunt-html-injection/SKILL.md) — HTML, email/PDF template, and dangling-markup injection
- [`hunt-http-smuggling`](hunt-http-smuggling/SKILL.md) — `CL.TE`, `TE.CL`, `TE.TE`, and HTTP/2 request smuggling
- [`hunt-idor`](hunt-idor/SKILL.md) — Broken object-level authorization with mandatory two-account proof
- [`hunt-lfi`](hunt-lfi/SKILL.md) — Path traversal, PHP wrappers, `/proc/self/environ`, and log poisoning
- [`hunt-misc`](hunt-misc/SKILL.md) — Cross-cutting role/PAT boundaries, post-removal persistence, CRLF, and parser differentials
- [`hunt-nosqli`](hunt-nosqli/SKILL.md) — MongoDB/NoSQL operator and `$where` injection
- [`hunt-open-redirect`](hunt-open-redirect/SKILL.md) — Parser/host-validation bypasses chained with OAuth or SSRF
- [`hunt-race-condition`](hunt-race-condition/SKILL.md) — Single-packet HTTP/2 and Turbo Intruder TOCTOU double-spend testing
- [`hunt-rce`](hunt-rce/SKILL.md) — OS command injection, filter bypasses, and blind OOB execution
- [`hunt-sqli`](hunt-sqli/SKILL.md) — Error, UNION, boolean, statistical time-blind (`Welch t > 3`), and OOB SQLi
- [`hunt-ssrf`](hunt-ssrf/SKILL.md) — Server-side request forgery, IP obfuscation, redirect chains, and IMDS
- [`hunt-ssti`](hunt-ssti/SKILL.md) — Server-side template injection across Jinja2, Twig, Freemarker, ERB, and Thymeleaf
- [`hunt-websocket`](hunt-websocket/SKILL.md) — Cross-Site WebSocket Hijacking (CSWSH), WS IDOR, and frame injection
- [`hunt-xss`](hunt-xss/SKILL.md) — Reflected, stored, blind, and mXSS with CSP bypasses
- [`hunt-xxe`](hunt-xxe/SKILL.md) — Classic, blind OOB DTD, XInclude, and SVG/DOCX XML external entity injection

### Authentication, Identity & Session (11)
- [`hunt-ato`](hunt-ato/SKILL.md) — End-to-end account takeover taxonomy across reset, email change, OAuth, and sessions
- [`hunt-auth-bypass`](hunt-auth-bypass/SKILL.md) — Path normalization, verb/header spoofing, JWT flaws, and legacy protocol bypasses
- [`hunt-brute-force`](hunt-brute-force/SKILL.md) — Rate-limit bypasses on login, OTP, and reset flows under strict safety caps
- [`hunt-captcha-bypass`](hunt-captcha-bypass/SKILL.md) — CAPTCHA token omission, reuse, and backend verification flaws
- [`hunt-forgot-password`](hunt-forgot-password/SKILL.md) — Password-reset Host poisoning, token entropy/reuse, and parameter pollution
- [`hunt-jwt-crypto`](hunt-jwt-crypto/SKILL.md) — `alg=none`, RS256-to-HS256 confusion, `kid`/`jku` abuse, and weak secrets
- [`hunt-ldap`](hunt-ldap/SKILL.md) — LDAP filter injection and directory authentication bypass
- [`hunt-mfa-bypass`](hunt-mfa-bypass/SKILL.md) — MFA step-skipping, response tampering, OTP reuse/race, and factor downgrades
- [`hunt-oauth`](hunt-oauth/SKILL.md) — `redirect_uri` tampering, `state` CSRF, PKCE downgrade, and account-linking ATO
- [`hunt-saml`](hunt-saml/SKILL.md) — XML Signature Wrapping (`XSW1–XSW8`), signature stripping, and `NameID` comment injection
- [`hunt-session`](hunt-session/SKILL.md) — Session fixation, post-logout/reset token persistence, and cookie-scope flaws

### Frameworks, Cloud, Containers & Enterprise (17)
- [`hunt-aspnet`](hunt-aspnet/SKILL.md) — ASP.NET ViewState MAC/encryption, dual-parser differentials, WCF, Telerik, and Sitecore
- [`hunt-cicd`](hunt-cicd/SKILL.md) — GitHub Actions `pull_request_target`, expression/artifact/cache poisoning, Jenkins, and OIDC
- [`hunt-cloud-misconfig`](hunt-cloud-misconfig/SKILL.md) — S3/GCS/Azure Blob, Firebase RTDB, CloudWatch RUM Cognito, and IMDS
- [`hunt-k8s`](hunt-k8s/SKILL.md) — K8s API RBAC, kubelet `10250`, `nodes/proxy`, `etcd`, `docker.sock`, and container escapes
- [`hunt-laravel`](hunt-laravel/SKILL.md) — Laravel `APP_DEBUG`/Ignition, Telescope/Horizon, `.env` `APP_KEY`, and signed URLs
- [`hunt-nextjs`](hunt-nextjs/SKILL.md) — Next.js middleware bypass (`CVE-2025-29927`), Server Actions, `/_next/image` SSRF, and ISR
- [`hunt-nodejs`](hunt-nodejs/SKILL.md) — Prototype pollution to RCE, Express `trust proxy`, EJS/Pug SSTI, and `child_process`
- [`hunt-ntlm-info`](hunt-ntlm-info/SKILL.md) — Anonymous NTLMSSP Type-2 challenge `AV_PAIRS` AD topology disclosure
- [`hunt-sharepoint`](hunt-sharepoint/SKILL.md) — On-prem SharePoint EoL CVEs, `Authentication.asmx` SOAP, ToolShell preconditions, and `Picker.aspx`
- [`hunt-springboot`](hunt-springboot/SKILL.md) — Spring Boot Actuators (`/heapdump`, `/env`), SpEL, H2 console, Jolokia, and Spring4Shell
- [`cloud-iam-deep`](cloud-iam-deep/SKILL.md) — Post-credential AWS/Azure/GCP/Cognito IAM enumeration and escalation mapping
- [`enterprise-vpn-attack`](enterprise-vpn-attack/SKILL.md) — Cisco ASA, FortiGate, Citrix ADC, GlobalProtect, Ivanti, and F5 BIG-IP perimeter assessment
- [`vmware-vcenter-attack`](vmware-vcenter-attack/SKILL.md) — Internet-exposed vCenter/vSphere/Workspace ONE build correlation and safe checks
- [`m365-entra-attack`](m365-entra-attack/SKILL.md) — Entra ID tenant discovery, OneDrive user enum, capped serial ROPC, and CA analysis
- [`okta-attack`](okta-attack/SKILL.md) — Okta tenant discovery, factor enumeration, OIDC/SAML checks, and capped authn testing
- [`mid-engagement-ir-detection`](mid-engagement-ir-detection/SKILL.md) — Mid-engagement SOC mitigation & concurrent external attacker detection
- [`supply-chain-attack-recon`](supply-chain-attack-recon/SKILL.md) — Dependency confusion, GitHub Actions `zizmor`, Docker layer secrets, and SBOM CVEs

### AI / LLM Security (2)
- [`hunt-llm-ai`](hunt-llm-ai/SKILL.md) — Direct/indirect prompt injection, Unicode smuggling, OOB exfil, and OWASP `ASI01–ASI10`
- [`hunt-rag-vector`](hunt-rag-vector/SKILL.md) — Vector-DB exposure, cross-tenant retrieval IDOR, and persistent RAG corpus poisoning

### Mobile & Web3 (4)
- [`apk-redteam-pipeline`](apk-redteam-pipeline/SKILL.md) — Android APK acquisition, `jadx` decompilation, secret/Firebase/component testing, and Frida
- [`ios-redteam-pipeline`](ios-redteam-pipeline/SKILL.md) — iOS IPA analysis, `Info.plist`/ATS/AASA checks, URL schemes, and runtime hooking
- [`web3-audit`](web3-audit/SKILL.md) — DeFi smart-contract auditing across 10 bug classes with Foundry mainnet-fork PoCs
- [`meme-coin-audit`](meme-coin-audit/SKILL.md) — EVM ERC-20 and Solana SPL/Token-2022 rug-pull and honeypot analysis

### Verification & Reporting (6)
- [`triage-validation`](triage-validation/SKILL.md) — Canonical System One 7-Question Gate, 4 Pre-Submission Gates, and Pre-Severity Gate
- [`exploit-completion`](exploit-completion/SKILL.md) — End-to-end exploit-chain completion audit
- [`evidence-hygiene`](evidence-hygiene/SKILL.md) — Evidence capture, timestamping, and sensitive PII/token redaction
- [`report-writing`](report-writing/SKILL.md) — Impact-first standard and structured technical vulnerability reports
- [`bugcrowd-reporting`](bugcrowd-reporting/SKILL.md) — Bugcrowd VRT (`P1–P5`) mapping and submission overlay
- [`redteam-report-template`](redteam-report-template/SKILL.md) — Client-facing red-team executive summaries and narrative finding cards

---

## Usage & Scope Governance

- **Authorization First:** Every skill requires an explicit engagement scope document (`scope.md`) defining authorized domains, CIDRs, rate limits, and Rules of Engagement.
- **Audit Trail:** Transformation, polish, and name-cleanup logs are stored under [`reports/`](reports/).
