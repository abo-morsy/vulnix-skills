---
name: hunt-forgot-password
description: >
  Use when auditing forgot-password and account-recovery flows for username/email enumeration (response/status/length/timing diffs), reset token leakage in API responses or cross-origin Referer headers (H1 #173551), reset token reuse after consumption, missing rate limits, weak/predictable tokens, or missing token expiration. Do not use for Host-header reset-link poisoning (use hunt-host-header) or assembling full ATO chains (hand off to hunt-ato).
---

# Forgot Password & Account Recovery Testing

## Objective

Identify and verify enumeration, token-leakage, token-reuse, entropy, and rate-limiting flaws in password-reset and recovery flows.

## When To Use

- Auditing `/forgot-password`, `/reset-password`, `/api/auth/recovery`, and `/reset?token=...` pages.
- **Do NOT use when** testing `Host`/`X-Forwarded-Host` reset-email poisoning (use `hunt-host-header`) or assembling multi-step ATO chains (hand off to `hunt-ato`).

## Workflow Steps

## Autonomous Testing Priority

**Start with username enumeration — it's the fastest win and gates the rest.**

**Pattern 1 — Username enumeration (response difference for valid vs invalid email):**
1. POST to the forgot-password endpoint with a clearly invalid email (e.g. `nonexistent@fakedomain12345.com`) — record the response body, status code, and length
2. POST with an email you know exists (or try common patterns like `admin@target.com`, `test@target.com`, `user@target.com`)
3. Compare responses: different message ("Email sent" vs "Email not found"), different HTTP status, or meaningfully different body length = username enumeration confirmed
4. Proof: enumeration is confirmed when the two responses differ measurably (baseline vs probe) in message text, status code, or body length

**Pattern 2 — Reset token exposed in the API response:**
Some APIs return the reset token directly in the response body (instead of only emailing it). POST to the forgot-password endpoint and look for a token, link, or code in the JSON/HTML response. If a token appears that lets you reset the password, that's an immediate account-takeover vector.

**Pattern 3 — Reset token replay (reuse after use):**
1. Complete a full password reset cycle: request token → use it to reset password
2. Immediately try submitting the same token again to the reset-password endpoint
3. If the second submission returns 200 or "success" → token not invalidated after use

**Pattern 4 — No rate limit on reset requests:**
Submit the forgot-password endpoint 10-20 times rapidly with the same email. If all succeed without a 429, lockout, or CAPTCHA → no rate limit (enumeration + token flooding is possible).

**Content-type:** Forgot-password endpoints are often JSON-based REST APIs. Use `application/x-www-form-urlencoded` only if the endpoint is a traditional HTML form (check the login page's HTML to determine form encoding).

**Proof:** Username enumeration = measurably different response (body/status/length). Token exposure = token in response body. Token replay = second successful use of a consumed token.

---

## Vulnerability Classes in This Skill

### 1. Username Enumeration via Password Reset
Different error messages for valid vs invalid accounts leaks the user list without authentication. Even timing differences (fast "no user found" vs slow "email queued") count.

High-value targets: admin accounts, employee email patterns, API keys derived from usernames.

### 2. Weak / Predictable Reset Tokens
A reset token derived from timestamp, username, or sequential IDs can be brute-forced:
- `base64(email + timestamp)` — decodable
- 4-6 digit numeric code — 10K guesses, easily feasible with no rate limit
- Sequential `token=1234`, `token=1235` — trivially enumerable

### 3. Token Not Bound to Session or IP
Most apps generate a token, email it, and accept it from any browser. A truly bound token should only work from the same IP or require the original session cookie. If neither is enforced → link forwarding = account takeover.

**Token leak via `Referer` / third-party resources.** When the token rides in the reset-page URL (`/reset?token=…`) and that page loads any cross-origin resource (analytics, ads, fonts, a CDN image), the full URL — token included — leaks to that third party in the `Referer` header. Check the reset page's outbound requests: if the token appears in any cross-origin `Referer`, it's harvestable without the victim's inbox. Same leak via a `<meta name=referrer>` misconfig or an outbound link the victim clicks from the reset page. Disclosed token-leak→ATO class: <https://hackerone.com/reports/173551>.

### 4. Reset Link Doesn't Expire
Common best practice: reset tokens expire within ~15–60 minutes (no hard RFC mandates the exact value; OWASP recommends a short, single-use lifetime). If a token from 24 hours ago still works → persistence risk for phishing attacks.

### 5. No Rate Limit on Reset Endpoint
An uncapped reset endpoint enables:
- Email flooding (DoS against victim's inbox)
- Token brute-force if the token space is small
- Username enumeration at scale

---

## Related Skills

- **`hunt-ato`** — owns the account-takeover CHAIN (password-reset is its path #1). This skill finds/proves the recovery-flow primitive; hand off to hunt-ato to assemble the full takeover.
- **`hunt-cache-poison`** — host-header injection during reset email generation (different vulnerability, same flow)
- **`hunt-brute-force`** — rate-limit testing pattern applies to the reset endpoint too
- **`hunt-auth-bypass`** — if the reset flow can be skipped entirely (go to `/reset-password?token=` with empty/null token)
- **`hunt-mfa-bypass`** — if MFA is required after reset, test the bypass there

<!-- VULNIX-ADDED: Email parameter array/BCC pollution & GET link-scanner pre-consumption check -->
### Reset Email Array / Comma Pollution & `GET` Token Pre-Consumption
- **Multiple-recipient parameter pollution**: On `POST /forgot-password`, test supplying two addresses (`email=victim@target.example&email=attacker@example.com`, JSON array `["victim@...","attacker@..."]`, or comma-separated `"victim@...,attacker@..."`) to see if the lookup matches the victim while the mailer sends the reset link to both.
- **Legacy `GET` pre-fetch / link-scanner token consumption**: Check whether a single `GET /reset?token=...` consumes the token immediately (enabling targeted account-reset DoS or scanner interaction) vs requiring `POST` confirmation.

<!-- VULNIX-ADDED: Class-specific System One verification criteria -->
## Verification (System One)

- **Measured Proof by Class**: Enumeration requires reproducible status/body/median-timing (`>= 20` samples) delta; token exposure/replay requires using the leaked/reused token to **change the test account password** and log in; `Referer` leaks require capturing an actual outbound third-party request carrying the token.
- No finding from this skill is reported as confirmed until it also passes the triage-validation 7-Question Gate.

<!-- VULNIX-ADDED: Authorized scope and class-specific safety boundaries -->
## Boundaries

- Follow `scope.md` strictly. Trigger password resets **only** against your own provisioned test accounts.

<!-- VULNIX-ADDED: Worked Vulnix confirmed finding example -->
<!-- VULNIX-ADDED: sub-agent mapping -->
## Sub-Agent Mapping
- **recon-agent:** Maps password-reset request, token-verification, and password-update endpoints along with token length/format and rate-limit headers.
- **test-agent:** Tests Host/X-Forwarded-Host reset poisoning, token brute-force/predictability, token reuse/non-expiry, email-array parameter pollution, and response manipulation.
- **verification-agent:** Runs this skill's `## Verification (System One)` section, then the `triage-validation` 7-Question Gate, before any finding is confirmed.
- **report-agent:** Not applicable — findings flow to `report-writing` (or `redteam-report-template` / `bugcrowd-reporting`) after `verification-agent` confirms them.

## Example Output

- **Type**: Password Reset Token Exposed in API Response Body (CWE-200 / CWE-640)
- **Endpoint/Target**: `POST /api/v1/auth/forgot-password` -> `POST /api/v1/auth/reset-password`
- **Evidence**: Calling `/forgot-password` for `qa-alice@target.example` returned `200 OK` with `{"status":"sent","debug_token":"rst_98a7f21c..."}`. Submitting `debug_token` to `/reset-password` changed `qa-alice` password and allowed immediate login.
- **Severity**: Critical (CVSS 9.8) — Unauthenticated arbitrary account takeover.
- **Reproduction Steps**:
  1. POST `{"email":"qa-alice@target.example"}` to `/forgot-password` and extract `debug_token`.
  2. Submit `debug_token` to `/reset-password` and log in with the new password.

<!-- VULNIX-ADDED: Vulnix sub-agent phase mapping -->
