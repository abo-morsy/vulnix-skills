<div align="center">

![Vulnix Skills Banner](assets/vulnix-banner.png)

# Vulnix Skills

**Verification-Gated Offensive Security & Red-Team Skill Library for Multi-Agent Runtimes**

[![Skills](https://img.shields.io/badge/Skills-86-blue?style=for-the-badge)](README.md#complete-skill-catalog-86-skills)
[![Agents](https://img.shields.io/badge/Sub--Agents-4%20Roles-purple?style=for-the-badge)](README.md#multi-agent-execution-pipeline)
[![Gate](https://img.shields.io/badge/Verification-System%20One%20%2B%207Q%20Gate-green?style=for-the-badge)](triage-validation/SKILL.md)
[![Audit](https://img.shields.io/badge/Validation-0%20Critical%20Failures-brightgreen?style=for-the-badge)](README.md#verification-system-one--the-7-question-gate)

[Why Vulnix](#why-vulnix-skills) · [Architecture](#multi-agent-execution-pipeline) · [Verification Gate](#verification-system-one--the-7-question-gate) · [Stack Dispatch](#stack-matched-dispatch-hunt-dispatch) · [Skill Catalog (86)](#complete-skill-catalog-86-skills) · [Quick Start](#quick-start)

</div>

---

## Why Vulnix Skills?

Most security prompt collections optimize for *generating payloads* rather than *proving impact*. In autonomous or multi-agent security testing, that produces noisy false positives: reflected HTML-encoded strings reported as XSS, single-request timing jitter reported as Blind SQLi, or unverified internal URLs reported as SSRF.

**Vulnix Skills** solves this with **86 standardized, verification-gated skills** built for multi-agent orchestration:

| Dimension | Generic Security Prompts | **Vulnix Skills** |
|---|---|---|
| **Finding Confirmation** | Accepts heuristic or single-response guesses | Requires **System One** class-specific proof + [`triage-validation`](triage-validation/SKILL.md) **7-Question Gate** |
| **Role Separation** | Single monolithic prompt | Explicit 4-role split: `recon-agent` → `test-agent` → `verification-agent` → `report-agent` |
| **Scope Safety** | Ad-hoc or easily ignored | Hard-bound to [`scope.md`](scope.example.md) allowlists, rate caps, and non-destructive proof rules |
| **Blind / Async Bugs** | Speculative claims | Mandatory OOB callbacks, two-account differentials, `0-TTL` DNS rebinding, or Welch `t > 3` stats |
| **Evidence & Reporting** | Raw unredacted dumps | Redacted, reproducible bundles via [`evidence-hygiene`](evidence-hygiene/SKILL.md) + VRT/CVSS overlays |

---

## Multi-Agent Execution Pipeline

![Vulnix Multi-Agent Verification-Gated Pipeline](assets/vulnix-architecture.png)

Every engagement flows from written authorization (`scope.md`) through four specialized sub-agent roles. No finding bypasses `verification-agent`:

```mermaid
flowchart LR
    S["scope.md + Target"] --> O["Orchestration Layer<br/>(bug-bounty / hunt-dispatch)"]
    O --> R["recon-agent<br/>Discovery & Fingerprinting"]
    R --> T["test-agent<br/>86 Hypothesis-Driven Skills"]
    T --> V["verification-agent<br/>System One + 7-Question Gate"]
    V -- "PASS (Confirmed)" --> E["evidence-hygiene<br/>Redaction & Repro Bundle"]
    E --> P["report-agent<br/>Deliverable Generation"]
    V -- "FAIL (Unproven / OOS)" --> K["Kill / Downgrade"]
```

| Sub-Agent Role | Core Responsibility | Key Skills |
|---|---|---|
| **`recon-agent`** | Asset discovery, JS/API mining, tech fingerprinting, and scope pruning | [`web2-recon`](web2-recon/SKILL.md), [`offensive-osint`](offensive-osint/SKILL.md), [`recon-scope-triage`](recon-scope-triage/SKILL.md) |
| **`test-agent`** | Hypothesis-driven payload testing across web, API, auth, cloud, mobile, and Web3 | `hunt-*`, [`security-arsenal`](security-arsenal/SKILL.md), [`web3-audit`](web3-audit/SKILL.md) |
| **`verification-agent`** | **System One** proof enforcement (OOB callbacks, 2-account diffs, Welch `t > 3`) | [`triage-validation`](triage-validation/SKILL.md), [`exploit-completion`](exploit-completion/SKILL.md), [`evidence-hygiene`](evidence-hygiene/SKILL.md) |
| **`report-agent`** | Impact-first technical reports, VRT overlays, and red-team executive summaries | [`report-writing`](report-writing/SKILL.md), [`redteam-report-template`](redteam-report-template/SKILL.md), [`bugcrowd-reporting`](bugcrowd-reporting/SKILL.md) |

---

## Verification (System One) & The 7-Question Gate

Before `report-agent` receives any finding, `verification-agent` must pass it through two sequential filters: **class-specific technical proof (`System One`)** and the canonical [`triage-validation`](triage-validation/SKILL.md) **7-Question Gate**.

```mermaid
flowchart TD
    C["Candidate Finding from test-agent"] --> S1{"1. System One<br/>Class-Specific Proof Met?"}
    S1 -- "No" --> D1["Drop / Re-test with Stronger Proof"]
    S1 -- "Yes" --> Q1{"2. In Scope per scope.md?"}
    Q1 -- "No" --> D2["Kill (Out of Scope)"]
    Q1 -- "Yes" --> Q2{"3. Passes 7-Question Gate<br/>(Reproducible, Not Duplicate, Real Impact)?"}
    Q2 -- "No" --> D3["Downgrade or Retract"]
    Q2 -- "Yes" --> PS{"4. Pre-Severity Gate<br/>(No Inflated Theoretical Impact)?"}
    PS -- "Pass" --> R["Redact Secrets (evidence-hygiene)<br/>-> Send to report-agent"]
```

### Required Proof by Vulnerability Class

| Vulnerability Class | Rejected (False Positive) | Required **System One** Proof |
|---|---|---|
| **XSS** ([`hunt-xss`](hunt-xss/SKILL.md)) | `&lt;script&gt;` reflection or `alert(1)` in hint text | Unescaped browser execution with unique canary / OOB browser-UA callback + session capability |
| **Blind SQLi** ([`hunt-sqli`](hunt-sqli/SKILL.md)) | Single `SLEEP(5)` delay on noisy network | Statistical differential (`Welch t > 3` across paired samples) or OOB DNS/HTTP exfil |
| **IDOR / BOLA** ([`hunt-idor`](hunt-idor/SKILL.md)) | Guessing `/users/2` returns `200 OK` public profile | Two-account differential proving Account B accesses/mutates Account A's private object |
| **SSRF** ([`hunt-ssrf`](hunt-ssrf/SKILL.md)) | `200 OK` without backend fetch evidence | Unique OOB Collaborator hit from target ASN, internal banner diff, or `0-TTL` DNS rebinding proof |
| **SSI / LaTeX** ([`hunt-ssi`](hunt-ssi/SKILL.md), [`hunt-ssti`](hunt-ssti/SKILL.md)) | Literal `<!--#echo...-->` or `\input` echoed back | Evaluated server variable/file output, rendered PDF inclusion, or authorized OOB execution |
| **Browser Extensions** ([`hunt-browser-extension`](hunt-browser-extension/SKILL.md)) | Broad `host_permissions` in `manifest.json` alone | Working PoC crossing origin/privilege boundary via `postMessage` or `onMessageExternal` |
| **Web3 / DeFi** ([`web3-audit`](web3-audit/SKILL.md)) | Static analyzer warning without state impact | Deterministic Foundry mainnet-fork PoC demonstrating measurable asset/invariant loss |

---

## Library Coverage & Stack-Matched Dispatch

### 86 Skills Across 8 Security Domains

```mermaid
pie showData
    title Vulnix Skills Distribution (86 Total)
    "Web & API Hunting (30)" : 30
    "Frameworks, Cloud & Enterprise (18)" : 18
    "Authentication & Identity (11)" : 11
    "Reconnaissance & OSINT (10)" : 10
    "Verification & Reporting (6)" : 6
    "Orchestration & Methodology (5)" : 5
    "Mobile & Web3 (4)" : 4
    "AI / LLM Security (2)" : 2
```

### Stack-Matched Dispatch (`hunt-dispatch`)

Rather than loading all 86 skills blindly, [`hunt-dispatch`](hunt-dispatch/SKILL.md) inspects the fingerprinted technology stack and routes `test-agent` to the exact high-signal cluster:

| Fingerprinted Stack / Surface | Dispatched Skill Cluster |
|---|---|
| **Next.js / Node.js / SPA + Cloud** | [`hunt-nextjs`](hunt-nextjs/SKILL.md), [`hunt-nodejs`](hunt-nodejs/SKILL.md), [`hunt-spa-api`](hunt-spa-api/SKILL.md), [`hunt-cloud-misconfig`](hunt-cloud-misconfig/SKILL.md) |
| **GraphQL / REST API + OAuth/OIDC** | [`hunt-graphql`](hunt-graphql/SKILL.md), [`hunt-api-misconfig`](hunt-api-misconfig/SKILL.md), [`hunt-idor`](hunt-idor/SKILL.md), [`hunt-oauth`](hunt-oauth/SKILL.md) |
| **Enterprise Perimeter (SSO / VPN / SharePoint)** | [`hunt-saml`](hunt-saml/SKILL.md), [`hunt-sharepoint`](hunt-sharepoint/SKILL.md), [`enterprise-vpn-attack`](enterprise-vpn-attack/SKILL.md), [`okta-attack`](okta-attack/SKILL.md) |
| **Spring Boot / ASP.NET / Kubernetes** | [`hunt-springboot`](hunt-springboot/SKILL.md), [`hunt-aspnet`](hunt-aspnet/SKILL.md), [`hunt-k8s`](hunt-k8s/SKILL.md), [`hunt-cicd`](hunt-cicd/SKILL.md) |
| **AI / LLM & RAG Applications** | [`hunt-llm-ai`](hunt-llm-ai/SKILL.md), [`hunt-rag-vector`](hunt-rag-vector/SKILL.md), [`hunt-ssrf`](hunt-ssrf/SKILL.md) |
| **Mobile & Browser Clients** | [`apk-redteam-pipeline`](apk-redteam-pipeline/SKILL.md), [`ios-redteam-pipeline`](ios-redteam-pipeline/SKILL.md), [`hunt-browser-extension`](hunt-browser-extension/SKILL.md) |
| **DeFi / Smart Contracts** | [`web3-audit`](web3-audit/SKILL.md), [`meme-coin-audit`](meme-coin-audit/SKILL.md) |

---

## Quick Start

1. **Clone the repository:**
   ```bash
   git clone https://github.com/abo-morsy/vulnix-skills.git
   cd vulnix-skills
   ```
2. **Define engagement authorization:**
   Copy [`scope.example.md`](scope.example.md) to `scope.md` in your engagement workspace and populate authorized domains, CIDRs, rate limits, and exclusions.
3. **Load by phase or stack:**
   - **Unknown surface / start of engagement:** Load [`bug-bounty`](bug-bounty/SKILL.md) or [`bb-methodology`](bb-methodology/SKILL.md) to route Phase 1 recon.
   - **Fingerprinted tech stack:** Load [`hunt-dispatch`](hunt-dispatch/SKILL.md) to load the exact matching `hunt-*` skill cluster.
   - **Red-team engagement governance:** Load [`redteam-mindset`](redteam-mindset/SKILL.md) alongside [`mid-engagement-ir-detection`](mid-engagement-ir-detection/SKILL.md).

---

## Standard 8-Section Skill Schema

Every `SKILL.md` in this library follows an identical, runtime-parseable structure:

1. **YAML Frontmatter** — Narrow trigger `description` (and `triggers` where applicable)
2. **`## Objective`** — Targeted security outcome
3. **`## When To Use`** — Explicit inclusion criteria and `Do NOT use when...` routing
4. **`## Workflow Steps`** — Full payloads, commands, CVEs, bypass tables, and detection logic
5. **`## Verification (System One)`** — Concrete class-specific proof rules + mandatory `triage-validation` 7-Question Gate
6. **`## Boundaries`** — `scope.md` allowlist enforcement, rate-limit caps, and safety guardrails
7. **`## Sub-Agent Mapping`** — Explicit assignments for `recon-agent`, `test-agent`, `verification-agent`, and `report-agent`
8. **`## Example Output`** — Worked confirmed finding with concrete HTTP/CLI/fork evidence

---

## Complete Skill Catalog (86 Skills)

<details open>
<summary><strong>Orchestration & Methodology (5)</strong></summary>

| Skill | Focus |
|---|---|
| [`bb-methodology`](bb-methodology/SKILL.md) | 5-phase non-linear hunting workflow & Wide-vs-Deep route selection |
| [`bug-bounty`](bug-bounty/SKILL.md) | Master security testing orchestrator & local workstation tool/wordlist path resolver |
| [`hunt-dispatch`](hunt-dispatch/SKILL.md) | Engagement mode confirmation & stack-matched skill-cluster dispatcher |
| [`redteam-mindset`](redteam-mindset/SKILL.md) | Red-team operator discipline, data minimization, and 2-technique cross-validation |
| [`security-arsenal`](security-arsenal/SKILL.md) | Multi-class payload, WAF bypass, `gf` pattern, and triage reference library |

</details>

<details>
<summary><strong>Reconnaissance, OSINT & Surface Discovery (10)</strong></summary>

| Skill | Focus |
|---|---|
| [`web2-recon`](web2-recon/SKILL.md) | 7-stage external web2 recon pipeline (`subfinder`, `dnsx`, `httpx`, `katana`, JS secrets) |
| [`offensive-osint`](offensive-osint/SKILL.md) | Operational OSINT probes, 48-pattern secret regexes, and read-only validators |
| [`osint-methodology`](osint-methodology/SKILL.md) | 5-stage external OSINT framework, 29-type asset graph, and confidence upgrades |
| [`recon-scope-triage`](recon-scope-triage/SKILL.md) | Scope filtering, namespace-collision cleanup, and soft-404 pruning |
| [`regression-hunting`](regression-hunting/SKILL.md) | Deterministic snapshot diffing (`cbh diff`) for new surface and status regressions |
| [`hunt-subdomain`](hunt-subdomain/SKILL.md) | Dangling DNS/CNAME discovery and subdomain takeover verification |
| [`hunt-source-leak`](hunt-source-leak/SKILL.md) | Exposed `.git`, `.env`, sourcemaps, and backup archive discovery |
| [`hunt-shadow-api`](hunt-shadow-api/SKILL.md) | Undocumented/deprecated API discovery from JS bundles, mobile binaries, and archives |
| [`hunt-spa-api`](hunt-spa-api/SKILL.md) | SPA JS bundle harvesting and unauthenticated vs gated route mapping |
| [`hunt-tls-network`](hunt-tls-network/SKILL.md) | Perimeter TLS/HSTS, DNS `AXFR`, email auth (`DMARC`/`SPF`), and mTLS header checks |

</details>

<details>
<summary><strong>Web & API Vulnerability Hunting (30)</strong></summary>

| Skill | Focus |
|---|---|
| [`hunt-api-misconfig`](hunt-api-misconfig/SKILL.md) | REST BFLA, mass assignment, verb tampering, and API version bypasses |
| [`hunt-business-logic`](hunt-business-logic/SKILL.md) | Workflow step-skipping, negative values, rounding drift, and tier abuse |
| [`hunt-cache-poison`](hunt-cache-poison/SKILL.md) | Unkeyed header/param cache poisoning and web cache deception |
| [`hunt-clickjacking`](hunt-clickjacking/SKILL.md) | Frameable sensitive state-changing actions and frame-buster bypasses |
| [`hunt-cors`](hunt-cors/SKILL.md) | Reflected, wildcard, and `null`-origin credentialed CORS exfiltration |
| [`hunt-csrf`](hunt-csrf/SKILL.md) | CSRF token/SameSite/Origin validation bypasses on sensitive actions |
| [`hunt-deserialization`](hunt-deserialization/SKILL.md) | Java, PHP, .NET, Python, and YAML unsafe deserialization |
| [`hunt-dom`](hunt-dom/SKILL.md) | DOM XSS, client-side prototype pollution, `postMessage`, and DOM clobbering |
| [`hunt-exceptional-conditions`](hunt-exceptional-conditions/SKILL.md) | Fail-open error handling and edge-input state bypasses |
| [`hunt-file-upload`](hunt-file-upload/SKILL.md) | Extension/MIME bypasses, polyglots, SVG XSS, XXE, and ZipSlip |
| [`hunt-fintech-graphql`](hunt-fintech-graphql/SKILL.md) | Ledger/wallet GraphQL IDOR, idempotency replay, precision drift, and KYC leaks |
| [`hunt-graphql`](hunt-graphql/SKILL.md) | GraphQL introspection/field-suggestion, node IDOR, alias batching, and injections |
| [`hunt-grpc`](hunt-grpc/SKILL.md) | gRPC reflection, `.proto` extraction, and RPC authorization/injection testing |
| [`hunt-host-header`](hunt-host-header/SKILL.md) | Host/`X-Forwarded-Host` reset poisoning, cache poisoning, and vhost routing bypasses |
| [`hunt-html-injection`](hunt-html-injection/SKILL.md) | HTML, email/PDF template, and dangling-markup injection |
| [`hunt-http-smuggling`](hunt-http-smuggling/SKILL.md) | `CL.TE`, `TE.CL`, `TE.TE`, and HTTP/2 request smuggling |
| [`hunt-idor`](hunt-idor/SKILL.md) | Broken object-level authorization with mandatory two-account proof |
| [`hunt-lfi`](hunt-lfi/SKILL.md) | Path traversal, PHP wrappers, `/proc/self/environ`, and log poisoning |
| [`hunt-misc`](hunt-misc/SKILL.md) | Cross-cutting role/PAT boundaries, post-removal persistence, CRLF, and parser differentials |
| [`hunt-nosqli`](hunt-nosqli/SKILL.md) | MongoDB/NoSQL operator and `$where` injection |
| [`hunt-open-redirect`](hunt-open-redirect/SKILL.md) | Parser/host-validation bypasses chained with OAuth or SSRF |
| [`hunt-race-condition`](hunt-race-condition/SKILL.md) | Single-packet HTTP/2 and Turbo Intruder TOCTOU double-spend testing |
| [`hunt-rce`](hunt-rce/SKILL.md) | OS command injection, filter bypasses, and blind OOB execution |
| [`hunt-sqli`](hunt-sqli/SKILL.md) | Error, UNION, boolean, statistical time-blind (`Welch t > 3`), and OOB SQLi |
| [`hunt-ssi`](hunt-ssi/SKILL.md) | Server-Side Includes (SSI) and Edge Side Includes (ESI) injection (`#echo`, `#include`, `#exec`, `<esi:include>`) |
| [`hunt-ssrf`](hunt-ssrf/SKILL.md) | Server-side request forgery, IP obfuscation, redirect chains, `0-TTL` DNS rebinding, and IMDS |
| [`hunt-ssti`](hunt-ssti/SKILL.md) | Server-side template injection across Jinja2, Twig, Freemarker, ERB, Thymeleaf, and LaTeX/PDF |
| [`hunt-websocket`](hunt-websocket/SKILL.md) | Cross-Site WebSocket Hijacking (CSWSH), WS IDOR, and frame injection |
| [`hunt-xss`](hunt-xss/SKILL.md) | Reflected, stored, blind, and mXSS with CSP bypasses |
| [`hunt-xxe`](hunt-xxe/SKILL.md) | Classic, blind OOB DTD, XInclude, and SVG/DOCX XML external entity injection |

</details>

<details>
<summary><strong>Authentication, Identity & Session (11)</strong></summary>

| Skill | Focus |
|---|---|
| [`hunt-ato`](hunt-ato/SKILL.md) | End-to-end account takeover taxonomy across reset, email change, OAuth, and sessions |
| [`hunt-auth-bypass`](hunt-auth-bypass/SKILL.md) | Path normalization, verb/header spoofing, JWT flaws, and legacy protocol bypasses |
| [`hunt-brute-force`](hunt-brute-force/SKILL.md) | Rate-limit bypasses on login, OTP, and reset flows under strict safety caps |
| [`hunt-captcha-bypass`](hunt-captcha-bypass/SKILL.md) | CAPTCHA token omission, reuse, and backend verification flaws |
| [`hunt-forgot-password`](hunt-forgot-password/SKILL.md) | Password-reset Host poisoning, token entropy/reuse, and parameter pollution |
| [`hunt-jwt-crypto`](hunt-jwt-crypto/SKILL.md) | `alg=none`, RS256-to-HS256 confusion, `kid`/`jku` abuse, and weak secrets |
| [`hunt-ldap`](hunt-ldap/SKILL.md) | LDAP filter injection and directory authentication bypass |
| [`hunt-mfa-bypass`](hunt-mfa-bypass/SKILL.md) | MFA step-skipping, response tampering, OTP reuse/race, and factor downgrades |
| [`hunt-oauth`](hunt-oauth/SKILL.md) | `redirect_uri` tampering, `state` CSRF, PKCE downgrade, and account-linking ATO |
| [`hunt-saml`](hunt-saml/SKILL.md) | XML Signature Wrapping (`XSW1–XSW8`), signature stripping, and `NameID` comment injection |
| [`hunt-session`](hunt-session/SKILL.md) | Session fixation, post-logout/reset token persistence, and cookie-scope flaws |

</details>

<details>
<summary><strong>Frameworks, Cloud, Containers & Enterprise (18)</strong></summary>

| Skill | Focus |
|---|---|
| [`hunt-aspnet`](hunt-aspnet/SKILL.md) | ASP.NET ViewState MAC/encryption, dual-parser differentials, WCF, Telerik, and Sitecore |
| [`hunt-browser-extension`](hunt-browser-extension/SKILL.md) | MV2/MV3 manifest permissions, `postMessage` / `onMessageExternal` bridges, content-script DOM XSS, and storage secrets |
| [`hunt-cicd`](hunt-cicd/SKILL.md) | GitHub Actions `pull_request_target`, expression/artifact/cache poisoning, Jenkins, and OIDC |
| [`hunt-cloud-misconfig`](hunt-cloud-misconfig/SKILL.md) | S3/GCS/Azure Blob, Firebase RTDB, CloudWatch RUM Cognito, and IMDS |
| [`hunt-k8s`](hunt-k8s/SKILL.md) | K8s API RBAC, kubelet `10250`, `nodes/proxy`, `etcd`, `docker.sock`, and container escapes |
| [`hunt-laravel`](hunt-laravel/SKILL.md) | Laravel `APP_DEBUG`/Ignition, Telescope/Horizon, `.env` `APP_KEY`, and signed URLs |
| [`hunt-nextjs`](hunt-nextjs/SKILL.md) | Next.js middleware bypass (`CVE-2025-29927`), Server Actions, `/_next/image` SSRF, and ISR |
| [`hunt-nodejs`](hunt-nodejs/SKILL.md) | Prototype pollution to RCE, Express `trust proxy`, EJS/Pug SSTI, and `child_process` |
| [`hunt-ntlm-info`](hunt-ntlm-info/SKILL.md) | Anonymous NTLMSSP Type-2 challenge `AV_PAIRS` AD topology disclosure |
| [`hunt-sharepoint`](hunt-sharepoint/SKILL.md) | On-prem SharePoint EoL CVEs, `Authentication.asmx` SOAP, ToolShell preconditions, and `Picker.aspx` |
| [`hunt-springboot`](hunt-springboot/SKILL.md) | Spring Boot Actuators (`/heapdump`, `/env`), SpEL, H2 console, Jolokia, and Spring4Shell |
| [`cloud-iam-deep`](cloud-iam-deep/SKILL.md) | Post-credential AWS/Azure/GCP/Cognito IAM enumeration and escalation mapping |
| [`enterprise-vpn-attack`](enterprise-vpn-attack/SKILL.md) | Cisco ASA, FortiGate, Citrix ADC, GlobalProtect, Ivanti, and F5 BIG-IP perimeter assessment |
| [`vmware-vcenter-attack`](vmware-vcenter-attack/SKILL.md) | Internet-exposed vCenter/vSphere/Workspace ONE build correlation and safe checks |
| [`m365-entra-attack`](m365-entra-attack/SKILL.md) | Entra ID tenant discovery, OneDrive user enum, capped serial ROPC, and CA analysis |
| [`okta-attack`](okta-attack/SKILL.md) | Okta tenant discovery, factor enumeration, OIDC/SAML checks, and capped authn testing |
| [`mid-engagement-ir-detection`](mid-engagement-ir-detection/SKILL.md) | Mid-engagement SOC mitigation & concurrent external attacker detection |
| [`supply-chain-attack-recon`](supply-chain-attack-recon/SKILL.md) | Dependency confusion, GitHub Actions `zizmor`, Docker layer secrets, and SBOM CVEs |

</details>

<details>
<summary><strong>AI / LLM Security (2)</strong></summary>

| Skill | Focus |
|---|---|
| [`hunt-llm-ai`](hunt-llm-ai/SKILL.md) | Direct/indirect prompt injection, Unicode smuggling, OOB exfil, and OWASP `ASI01–ASI10` |
| [`hunt-rag-vector`](hunt-rag-vector/SKILL.md) | Vector-DB exposure, cross-tenant retrieval IDOR, and persistent RAG corpus poisoning |

</details>

<details>
<summary><strong>Mobile & Web3 (4)</strong></summary>

| Skill | Focus |
|---|---|
| [`apk-redteam-pipeline`](apk-redteam-pipeline/SKILL.md) | Android APK acquisition, `jadx` decompilation, secret/Firebase/component testing, and Frida |
| [`ios-redteam-pipeline`](ios-redteam-pipeline/SKILL.md) | iOS IPA analysis, `Info.plist`/ATS/AASA checks, URL schemes, and runtime hooking |
| [`web3-audit`](web3-audit/SKILL.md) | DeFi smart-contract auditing across 10 bug classes with Foundry mainnet-fork PoCs |
| [`meme-coin-audit`](meme-coin-audit/SKILL.md) | EVM ERC-20 and Solana SPL/Token-2022 rug-pull and honeypot analysis |

</details>

<details>
<summary><strong>Verification & Reporting (6)</strong></summary>

| Skill | Focus |
|---|---|
| [`triage-validation`](triage-validation/SKILL.md) | Canonical System One 7-Question Gate, 4 Pre-Submission Gates, and Pre-Severity Gate |
| [`exploit-completion`](exploit-completion/SKILL.md) | End-to-end exploit-chain completion audit |
| [`evidence-hygiene`](evidence-hygiene/SKILL.md) | Evidence capture, timestamping, and sensitive PII/token redaction |
| [`report-writing`](report-writing/SKILL.md) | Impact-first standard and structured technical vulnerability reports |
| [`bugcrowd-reporting`](bugcrowd-reporting/SKILL.md) | Bugcrowd VRT (`P1–P5`) mapping and submission overlay |
| [`redteam-report-template`](redteam-report-template/SKILL.md) | Client-facing red-team executive summaries and narrative finding cards |

</details>

---

## Repository Layout

```text
vulnix-skills/
├── README.md
├── CONTRIBUTING.md
├── scope.example.md
├── LICENSE
├── assets/
│   ├── vulnix-banner.png
│   └── vulnix-architecture.png
├── reports/
│   ├── stage6-polish.md
│   └── stage6b-name-cleanup.md
└── <86 skill directories>/
    └── SKILL.md (+ optional references/ & scripts/)
```

---

## Governance & Responsible Use

- **Authorized Engagements Only:** All skills require an explicit [`scope.md`](scope.example.md) defining authorized targets, rate limits, and Rules of Engagement.
- **Contributing:** See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the required 8-section skill template and System One verification standards.
- **License:** See [`LICENSE`](LICENSE).
