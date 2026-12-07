---
name: hunt-captcha-bypass
description: >
  Use when testing CAPTCHA-protected forms (login, registration, password reset, contact, checkout) for missing server-side validation (omitted or empty/null token), solved-token replay, cross-endpoint/cross-session token reuse, reactive post-N threshold bypass, concurrent sliding-window bypass, or predictable custom CAPTCHAs. Do not use for IP-header rate-limit bypasses without CAPTCHA (use hunt-brute-force) or reset token flaws (use hunt-forgot-password).
---

# CAPTCHA Bypass Testing

## Objective

Identify and verify server-side CAPTCHA validation, binding, single-use, and threshold flaws using negative-control baselines.

## When To Use

- Forms/APIs enforcing reCAPTCHA, hCaptcha, Turnstile, or custom CAPTCHAs (`captcha_token`, `captcha_answer`).
- **Do NOT use when** testing login/OTP rate limits without CAPTCHA (use `hunt-brute-force`) or password-reset token flaws (use `hunt-forgot-password`).

## Workflow Steps

## Autonomous Testing Priority

**The fastest test: just omit the CAPTCHA field entirely. Most CAPTCHA bypass bugs are client-side-only validation.**

**Pattern 1 — Omit the CAPTCHA field (most common, most automatable):**
1. GET the form/endpoint that shows a CAPTCHA to understand its field name (usually `g-recaptcha-response`, `captcha`, `captcha_token`, `captcha_answer`, `h-captcha-response`)
2. POST the form with ALL fields EXCEPT the CAPTCHA field
3. If the action succeeds (200, redirect, or "success" message) → no server-side CAPTCHA validation
4. Proof: the state-changing action completes without a valid CAPTCHA field (compare against a baseline request that includes it)

**Pattern 2 — Empty or null CAPTCHA value:**
Instead of omitting the field entirely, include it with an empty string, `null`, `0`, or `undefined`:
```
captcha=&email=test@example.com&password=test123
```
Some apps validate field presence but not content.

**Pattern 3 — Replay a previously solved CAPTCHA token:**
1. Complete one legitimate CAPTCHA challenge and capture the `g-recaptcha-response` token
2. Submit a second request immediately with the SAME token value
3. If the second submission also succeeds → token is not single-use (replay attack)
4. A replayed token can be shared across automated requests

**Pattern 4 — Test without CAPTCHA on similar endpoints:**
Some apps add CAPTCHA to the registration form but forget the password reset, API endpoint, or mobile API path (`/api/register` vs `/register`). Try the same action via the API path without any CAPTCHA field.

**Pattern 5 — Rate/throughput-gated "prove you're automated" challenges:**
Some apps define CAPTCHA "bypass" as simply exceeding the rate a human could plausibly sustain —
e.g. "N submissions within T seconds" — checked by a middleware that counts REQUESTS REACHING the
route, not successful outcomes. Garbage/placeholder payloads satisfy this exactly as well as valid
ones, since the counter increments regardless of whether the request's own validation passes.

**Timing note (sliding-window counters):** don't solve this one request at a time — a sequential
pace (seconds between each request) structurally cannot land N requests inside a short sliding
window, and issuing more requests serially does not fix it. A typical failing pattern is 12
requests spread across ~250 seconds when the check requires ~10 requests within 20 seconds.
Instead fire the requests **concurrently** (e.g. `"concurrency": N` on a single request call, or
any parallel-request primitive your tooling offers, with N >= the required count) so they arrive
simultaneously and satisfy the sliding window trivially. Check the endpoint's own
required-field validation first (e.g. a `rating` field that can't be null) so the concurrent
payload is at least well-formed enough to reach the counting middleware, even if other fields
(like the CAPTCHA answer itself) are wrong or reused.

**What to skip in automated testing:** Solving real reCAPTCHA/hCaptcha programmatically (OCR, audio bypass) requires external services. Only attempt if patterns 1-4 fail and the test budget allows.

**Proof:** Any successful state-changing action (account created, login succeeded, form submitted) that completed without a valid CAPTCHA token confirms the bypass.

---

## Vulnerability Classes in This Skill

### 1. Client-Side-Only CAPTCHA Validation
JavaScript hides/disables the submit button until CAPTCHA is solved, but the server never checks the CAPTCHA token. Direct API calls bypass the UI gate entirely.

### 2. CAPTCHA Not Tied to Session or Action
A token solved for login is accepted on the registration endpoint (or any other). The server validates "is this a real CAPTCHA solution?" but not "is this the right solution for THIS action?".

### 3. Single-Use Not Enforced
CAPTCHA tokens (especially reCAPTCHA v2) are meant to be consumed after one use. If the server doesn't revoke them after verification, a single human-solved token becomes reusable for many requests.

### 4. CAPTCHA Added Reactively (Only After N Failures)
Some apps only show CAPTCHA after 3-5 failed login attempts. Before that threshold, no CAPTCHA is required → an attacker can make N-1 attempts per account indefinitely by resetting state between attempts.

### 5. Static or Predictable CAPTCHA
Math CAPTCHAs (`3 + 4 = ?`), simple image CAPTCHAs, or text CAPTCHAs with a finite answer set can be automated. These are custom CAPTCHA implementations, not Google/hCaptcha.

---

## Impact Chain

CAPTCHA bypass alone: **Medium** (enables automation of rate-limited actions)

CAPTCHA bypass + login endpoint = **brute force gate removed** → chain with `hunt-brute-force` → High/Critical

CAPTCHA bypass + registration endpoint = **account farming** → abuse, spam, resource exhaustion

CAPTCHA bypass + password reset = **token flooding** → chain with `hunt-forgot-password`

---

## Related Skills

- **`hunt-brute-force`** — CAPTCHA is often the only rate-limit gate; bypass unlocks brute force
- **`hunt-forgot-password`** — reset endpoints sometimes protected by CAPTCHA only
- **`hunt-race-condition`** — race the CAPTCHA validation window (submit before the token is revoked)

<!-- VULNIX-ADDED: Custom CAPTCHA challenge_id reuse & middleware Content-Type JSON/form mismatch -->
### Challenge-ID Desync & Middleware `Content-Type` Mismatch
- **Fixed `captcha_id` / `challenge_id` replay**: On custom image/math CAPTCHAs returning `{challenge_id, image}`, solve one challenge `(id_1, answer_1)` and test replaying the exact `(id_1, answer_1)` pair across multiple requests or sessions without requesting a new `challenge_id`.
- **Middleware parser mismatch**: If CAPTCHA middleware reads `request.form['g-recaptcha-response']`, test submitting the functional fields as `application/json` (or vice versa) to see if the controller accepts the body while CAPTCHA middleware skips validation.

<!-- VULNIX-ADDED: Class-specific System One verification criteria -->
## Verification (System One)

- **Baseline vs Bypassed State-Change Proof**: Show a negative control (invalid random CAPTCHA token rejected) alongside a successful state-changing execution (login, test registration, reset) with omitted/null/replayed token. Never claim "solvable by third-party OCR/solvers" as a server bug.
- No finding from this skill is reported as confirmed until it also passes the triage-validation 7-Question Gate.

<!-- VULNIX-ADDED: Authorized scope and class-specific safety boundaries -->
## Boundaries

- Follow `scope.md` strictly. Never bypass CAPTCHAs to spam third parties, farm bulk production accounts, or flood inboxes.

<!-- VULNIX-ADDED: Worked Vulnix confirmed finding example -->
<!-- VULNIX-ADDED: sub-agent mapping -->
## Sub-Agent Mapping
- **recon-agent:** Locates CAPTCHA-protected forms (reCAPTCHA, hCaptcha, Turnstile, custom image/audio CAPTCHAs) and inspects client validation tokens.
- **test-agent:** Tests parameter omission, empty/static token submission, token reuse across sessions, and backend verification bypasses without solving third-party anti-bot gates.
- **verification-agent:** Runs this skill's `## Verification (System One)` section, then the `triage-validation` 7-Question Gate, before any finding is confirmed.
- **report-agent:** Not applicable — findings flow to `report-writing` (or `redteam-report-template` / `bugcrowd-reporting`) after `verification-agent` confirms them.

## Example Output

- **Type**: CAPTCHA Token Replay (Missing Single-Use Enforcement) (CWE-294)
- **Endpoint/Target**: `POST /api/v1/auth/register`
- **Evidence**: Invalid `g-recaptcha-response: invalid` failed (`400 Invalid CAPTCHA`). Solving one challenge and replaying the identical token created both `qa-cap1@example.com` and `qa-cap2@example.com` (`201 Created`).
- **Severity**: Medium (CVSS 5.3) — Automated bypass of registration anti-abuse gate.
- **Reproduction Steps**:
  1. Solve one CAPTCHA and submit `POST /api/v1/auth/register` for `qa-cap1@example.com`.
  2. Replay the exact `g-recaptcha-response` for `qa-cap2@example.com` and observe `201 Created`.

<!-- VULNIX-ADDED: Vulnix sub-agent phase mapping -->
