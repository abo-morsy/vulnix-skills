---
name: triage-validation
description: "Canonical System One finding validation gate. Use BEFORE reporting or confirming ANY vulnerability finding from any hunt-* or methodology skill to enforce the 7-Question Gate, 4 Pre-Submission Gates, Layer-Ordering Trap check, Never-Submit List, Pre-Severity Gate, and Retraction Discipline."
sources: community, operator_experience
---

# Triage & Validation (System One Gate)

## Objective
Act as Vulnix's canonical **System One** verification authority so that no vulnerability finding is ever confirmed or submitted on LLM confidence, status-code heuristics, or unverified primitives alone.

## When To Use
- **Use when:**
  - Any `hunt-*` skill produces a candidate finding and needs confirmation before reporting.
  - Evaluating whether a finding qualifies as **High** or **Critical** (Pre-Severity Gate).
  - Checking for false-positive traps (Layer-Ordering Trap, status-code-only bypasses, single-account IDOR primitives, or Never-Submit items).
  - Deciding whether a previously claimed finding that failed reproduction must be retracted.
- **Do NOT use when:**
  - You are still performing initial recon or running discovery probes (use `bb-methodology` or the relevant `hunt-*` skill first, then route candidates here).
  - You only need screenshot/HAR redaction mechanics after validation passes (use `evidence-hygiene`) or final report prose formatting (use `report-writing` / `bugcrowd-reporting`).

## Workflow Steps

> **Scope of "STOP" in this skill:** This skill's gates kill INDIVIDUAL FINDINGS that fail validation. They do NOT authorize stopping the engagement. Killing a finding via the 7-Question Gate just means *that finding* doesn't get submitted — every other test class in the engagement is still pending. See `redteam-mindset` "DO NOT STOP primary directive" for the coverage-axis rule.
>
> "N/A hurts your validity ratio. Informative is neutral. Only submit what passes all 7 questions."

### 1. The 7-Question Gate (Ask IN ORDER — One Wrong Answer = KILL IT)

#### Q1: Can an attacker use this RIGHT NOW, step by step?
Complete this template:
```
1. Setup:   I need [own account / another user's ID / no account]
2. Request: [exact HTTP method, URL, headers, body — copy-paste ready]
3. Result:  I can [read / modify / delete] [exact data shown in response]
4. Impact:  The real-world consequence is [account takeover / PII read / money stolen]
5. Cost:    Time: [X minutes], Capital: [$0 / $X subscription required]
```
**If you CANNOT write step 2 as a real HTTP request -> KILL IT.**

#### Q2: Is the impact on the engagement's accepted severity/impact criteria?
Check the engagement scope document (`scope.md`) or rules of engagement. Find "Vulnerability Types" or "Out of Scope." Common tiers:
- **Critical**: Any-user ATO without interaction, RCE, SQLi with data exfil, admin auth bypass
- **High**: Mass PII exfil, privilege escalation, internal SSRF with data, stored XSS all users
- **Medium**: IDOR on specific user non-critical data, XSS on sensitive page requiring click
- **Low**: Non-sensitive info disclosure, clickjacking with PoC

**If your bug maps to a listed exclusion -> KILL IT.**

#### Q3: Is the root cause in an in-scope asset?
Confirm:
- Vulnerable domain is on the in-scope list (not `*.internal.target.com`)
- It's a production asset (not staging/dev unless explicitly in scope)
- It's not a third-party service the company just uses (not Stripe, Salesforce, Google Auth)

**If out-of-scope -> KILL IT.**

#### Q4: Does it require privileged access that an attacker can't realistically get?
- "Admin can do X" = centralization risk = **KILL IT** (on 99% of engagements)
- "Non-admin can do X that only admin should do" = valid
- "Requires physical access / MFA device" = usually invalid
- "Requires compromised victim account to work" = questionable, low severity at best

#### Q5: Is this already known or accepted behavior?
Search:
1. Prior engagement findings / disclosed reports: Ctrl+F endpoint name + bug class
2. GitHub issues on target repo: `is:issue label:security ENDPOINT_NAME`
3. `CHANGELOG.md` — does it mention this behavior?
4. API docs / design docs — is it documented as intended?

**If acknowledged/design decision -> KILL IT.**

#### Q6: Can you prove impact beyond "technically possible"?
- XSS -> show actual cookie theft or session hijack, not just `alert(1)` or `alert(document.domain)`
- SSRF -> hit an internal endpoint that returns data, not just DNS ping
- SQLi -> show actual data exfil from a real table, not just error message
- IDOR -> show actual other-user's data in response, not just a 200 status code

**If you can only show "technically possible" -> DOWNGRADE severity, not kill.**

**Two-account gate (access-control / IDOR / BOLA / BFLA):** Any broken-access-control finding claimed at **High or Critical** must be demonstrated with **two accounts you control**: from attacker account **A**, read or modify a resource that belongs to victim account **B**, and show **B's own data (or the mutation's effect) in A's response** — not a 200, not A's own data echoed back, not a self-to-self request. One-account "I could change the `id` and it didn't 403" is a *primitive*, not a demonstrated impact: document it at Low until the cross-account read/write is shown end to end. (Exception: a genuinely unauthenticated endpoint needs no second account — attacker = the public.)

#### Q7: Is this a known-invalid bug class?
Check the **NEVER SUBMIT LIST** below. If it's on this list without a chain -> **KILL IT.**

---

### 2. The Layer-Ordering Trap (Read Before Claiming Any Auth Bypass)

**A validation error does NOT prove you passed authentication.** Many stacks put a **global input sanitiser, body parser, or schema filter in front of the auth middleware.** A malformed body is rejected before auth is ever consulted, looking indistinguishable from "auth passed, validation failed."

**The test: re-send with a minimal WELL-FORMED body:**
```bash
# malformed body — trips the sanitiser, which runs FIRST
curl -s -X POST https://target/api/v1/resource -d '{'
# 400 {"code":"ERR-INPUT-0001","message":"Invalid text."} <- looks like auth bypass

# same endpoint, well-formed empty object — now auth is reached
curl -s -X POST https://target/api/v1/resource -H 'Content-Type: application/json' -d '{}'
# 401 {"code":"ERR-AUTH-0001","message":"Not authenticated. Please log in."}
```
- Probe auth with the *simplest valid* body the parser will accept, not a malformed one.
- If the error text is about **input shape or character class**, you are talking to a parser/sanitiser, not business logic.
- If the error text names a **domain field** (`accountId is required`) AND a well-formed body still returns it, proceed to Q6.
- Applies equally to WAF and CDN layers: an edge block is not an origin response.

---

### 3. The 4 Pre-Submission Gates (Run in Sequence — ALL 4 Must PASS)

- **Gate 0: Reality Check (30s):** Bug is REAL (confirmed with actual HTTP requests, not code reading alone); IN SCOPE; Reproducible from scratch in fresh session; Evidence ready.
- **Gate 1: Impact Validation (2m):** Can answer "What can attacker DO that they couldn't before?"; more than non-sensitive disclosure; real victim; not relying on unlikely victim action.
- **Gate 2: Deduplication Check (5m):** Searched prior disclosed findings database, GitHub issues, recent 5 disclosed reports, changelog/docs, Google.
- **Gate 3: Report Quality (10m):** Title `[Bug Class] in [Endpoint] allows [actor] to [impact]`; copy-pasteable HTTP request; screenshot/video of actual impact; severity matches CVSS 3.1 & engagement scope definitions; 1-2 sentence remediation; NEVER use "could potentially" or "may allow".

---

### 4. Never Submit List & Conditionally Valid Chains

**NEVER SUBMIT (unless chained):**
Missing CSP/HSTS/security headers; Missing SPF/DKIM/DMARC; GraphQL introspection alone; Banner/version disclosure without working CVE exploit; Clickjacking on non-sensitive pages; Tabnabbing; CSV injection without actual code execution; CORS `*` without credential exfil PoC; Logout CSRF; Self-XSS; Open redirect alone; OAuth `client_secret` in mobile app; SSRF DNS callback only; Host header injection alone; Rate limit on non-critical forms; Session not invalidated on logout; Concurrent sessions; Internal IP in error message; Mixed content; SSL weak ciphers; Missing `HttpOnly`/`Secure` flags alone; Broken external links; Autocomplete on password fields; Pre-account takeover (without specific conditions).

**CONDITIONALLY VALID — CHAIN REQUIRED:**
| Standalone Finding | Chain Required | Valid Result |
|---|---|---|
| Open redirect | + OAuth `redirect_uri` -> auth code theft | ATO (Critical) |
| Clickjacking | + sensitive action + working PoC | Medium |
| CORS wildcard | + credentialed request exfils user PII | High |
| CSRF | + sensitive action (transfer funds, change email, delete account) | High |
| Rate limit bypass | + OTP/reset token brute force succeeds | Medium/High |
| SSRF DNS-only | + internal service access + data returned | Medium |
| Host header injection | + password reset email uses injected host | High |
| Prompt injection | + reads other user's data (IDOR) | High |
| S3 bucket listing | + JS bundles contain API keys or OAuth secrets | Medium/High |
| Self-XSS | + CSRF to trigger it on victim without their knowledge | Medium |
| Subdomain takeover | + OAuth `redirect_uri` registered at that subdomain | Critical |
| GraphQL introspection | + auth bypass mutation or IDOR on `node()` | High |

---

### 5. CVSS 3.1 Quick Reference & Kill Fast Rules

| Finding | Score | Severity | Vector |
|---|---|---|---|
| IDOR read PII, any user, auth required | 6.5 | Medium | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` |
| IDOR write/delete, any user | 7.5 | High | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` |
| Auth bypass -> admin panel | 9.8 | Critical | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| Stored XSS -> cookie theft, stored | 8.5 | High | `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N` |
| SQLi -> full DB dump | 9.1 | Critical | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` |
| SSRF -> cloud metadata | 9.1 | Critical | `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N` |
| Race -> double spend | 7.5 | High | `AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N` |
| GraphQL auth bypass | 8.1 | High | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` |
| JWT none algorithm | 9.1 | Critical | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |

**Kill Fast Rules:** (1) 5-minute rule for Q1 template; (2) >2 simultaneous preconditions -> kill; (3) Nothing tangible walked away with -> kill; (4) "Admin can do X" -> kill; (5) Documented design behavior -> kill; (6) 30+ min on Q6 with no reproducible PoC -> kill.

### 6. Pre-Severity Gate (Before Any High or Critical Label)
1. Validated the FULL chain to attacker-attainable impact, not just one middle primitive?
2. Concrete one-sentence attacker takeaway (never "could lead to")?
3. Personally reproduced end-to-end at least twice?
4. No remaining inheritance/signature/audience gate blocking the chain?
5. Program has not historically capped this info-disclosure class at Low/Info?
6. For unauthenticated High/Critical (SSRF, RCE, injection): conclusive *non-destructive* PoC (OOB DNS/HTTP callback for blind; bounded arithmetic/single-response/whoami for reflected — never `rm`, writes, or mass extraction)?

### 7. Retraction Discipline & 7Q Cross-Link
When a previously claimed finding fails reproduction, **never silently drop it** — append a `Retracted` entry to the report appendix (original signal, disproving evidence, root cause, retraction date).

| 7Q Question | Discipline Rule (`bb-methodology`) |
|---|---|
| Q1 (real HTTP request) | Reproducibility Gate |
| Q2 (impact beyond info) | Pre-Severity Gate |
| Q3 (server-side state/leak) | Server-Policy-vs-State |
| Q4 (cross-tenant/user) | OOB Gate (blind) / Marker Discipline (reflective) |
| Q5 (not known/dup) | Disclosed-reports index + prior findings check |
| Q6 (impact beyond theoretical) | OOB Gate + Body-Diff Rule + Statistical-Sample Rule |
| Q7 (in scope) | `scope.md` lookup |

## Verification (System One)
This skill IS the canonical **System One** verification gate. A finding passes System One ONLY when:
1. All 7 questions (Q1–Q7) are answered with concrete HTTP requests, verified in-scope targets, and real impact proof (never status-code-only, reflection-only, or single-sample timing noise).
2. All 4 Pre-Submission Gates (Reality Check, Impact Validation, Deduplication, Report Quality) pass.
3. Any High/Critical claim clears all 6 items of the Pre-Severity Gate (including two-account proof for access control and Layer-Ordering Trap check for auth bypass).
4. Findings failing any gate are killed or downgraded (or formally retracted if previously logged).

## Boundaries
- **Authorized scope only:** Never validate or test assets outside written engagement authorization (`Q3`).
- **Non-destructive proof:** Use bounded, non-destructive PoCs (arithmetic eval, `id`/`whoami`, single-record read, OOB callback) — never `rm`, destructive writes, or mass PII/DB extraction.
- **No self-certification:** Never bypass a failed 7Q gate; if evidence is insufficient, gather proof and re-run the gate.

<!-- VULNIX-ADDED: sub-agent mapping -->
## Sub-Agent Mapping
- **recon-agent:** Not applicable — this skill operates strictly during post-test validation.
- **test-agent:** Not applicable — `test-agent` hands candidate PoCs off to `verification-agent` for this skill.
- **verification-agent:** Executes the mandatory 7-Question Gate, 4 Pre-Submission Gates, and `ALWAYS REJECTED` / `Conditionally Valid` checks on every candidate finding before confirmation.
- **report-agent:** Not applicable — verified outputs flow to `report-writing` once `verification-agent` clears them.

## Example Output
```markdown
## Validation Result: CONFIRMED (7Q + 4 Gates Passed)
- **Type:** IDOR (Broken Object Level Authorization)
- **Endpoint/Target:** `GET https://api.target.local/v1/orders/9002`
- **Evidence:** Attacker account A (`uid=1001`) retrieved Victim account B's (`uid=1002`) order JSON (`order_id=9002`, redacted PII) while unauthenticated request returned `401` and a bogus ID returned `404`.
- **Severity:** High (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` — 6.5–7.5 per program tier)
- **Reproduction steps:**
  1. Authenticate as Account A (`Authorization: Bearer <TOKEN_A>`).
  2. Send `GET /v1/orders/9002` (owned by Account B).
  3. Observe `200 OK` containing Account B's order details; repeat in fresh session to confirm reproducibility.
```
