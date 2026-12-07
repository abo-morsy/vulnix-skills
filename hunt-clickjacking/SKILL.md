---
name: hunt-clickjacking
description: >
  Use when auditing state-changing HTML UI pages (login, payment transfer, email/password/2FA settings, OAuth consent dialogs, admin actions) for clickjacking where both X-Frame-Options and CSP frame-ancestors are absent/bypassable AND the action succeeds inside a cross-origin iframe. Do not use for JSON/API endpoints, read-only marketing pages, or missing headers without a browser-framed PoC.
---

# Clickjacking (UI Redressing) Testing

## Objective

Identify and browser-verify exploitable clickjacking flaws where a sensitive, authenticated state-changing action succeeds inside an attacker-framed cross-origin iframe.

## When To Use

- Sensitive HTML pages performing state changes (transfers, email/password/2FA settings, OAuth consent, admin actions).
- **Do NOT use when** testing JSON APIs, read-only pages, or reporting missing `X-Frame-Options`/`CSP` headers without browser framing verification.

## Workflow Steps

## What is Clickjacking

Clickjacking (UI Redressing) lets an attacker load a target page inside a transparent iframe on a malicious site. The victim sees the attacker's decoy UI but clicks the hidden target UI beneath it. No JavaScript on the target is required.

**Highest-value targets:**
- Login / authentication pages — force login with attacker credentials
- Money transfer / checkout / "confirm payment" buttons
- Account settings (email change, password change, 2FA disable)
- OAuth / social-login "Authorize app" confirmation dialogs
- Admin actions (delete, promote user, change role)

## Protection Headers

Two mechanisms prevent framing:

```
X-Frame-Options: DENY              # strongest — blocks all framing
X-Frame-Options: SAMEORIGIN        # allows same-origin frames only
Content-Security-Policy: frame-ancestors 'none'     # CSP equivalent of DENY
Content-Security-Policy: frame-ancestors 'self'     # CSP equivalent of SAMEORIGIN
```

If NEITHER is present, the page is frameable from any origin.

## How to Test

Header-absence is the **trigger for investigation, not the finding**. Two steps:

**Step 1 — Header check (screening).** Fetch the target page and inspect the response headers:

```
curl -sI https://target.example/account/transfer | grep -iE 'x-frame-options|content-security-policy'
```
If BOTH `X-Frame-Options` and CSP `frame-ancestors` are absent, the page is a *candidate*. If either is present and restrictive (`DENY`/`SAMEORIGIN`/`frame-ancestors 'none'|'self'`), stop — it's protected.

**Step 2 — Prove it actually frames and clicks (required for a real finding).** Build a minimal PoC and load it in a real browser:

```html
<!doctype html>
<h1>Win a prize — click below</h1>
<iframe src="https://target.example/account/transfer"
        style="opacity:0.1;position:absolute;top:0;left:0;width:1000px;height:800px"></iframe>
```
Confirm ALL of the following, or it is not exploitable:
- The page **actually renders inside the iframe** (no framebusting JS that blanks/redirects it — e.g. `if(top!==self)` breakout, or a `Sec-Fetch-Dest`/JS frame check).
- The **sensitive action still works while framed** — critically, the action must succeed *cross-site*. If it relies on a session cookie set `SameSite=Lax` or `SameSite=Strict` (the modern default), the cookie is **not** sent on the cross-site framed request, and the clickjack fails. Verify the victim's authenticated state carries into the frame.
- The target is a **state-changing action** (transfer, settings/email/password change, 2FA disable, OAuth authorize, admin action), not a read-only page.

**Strategy:** target the most sensitive action pages first — severity scales directly with what the victim is tricked into doing.

## False Positives

- Public, read-only pages (home/marketing) lacking frame protection are low/informational — no sensitive action to redress.
- APIs and non-HTML endpoints (JSON, images) are not clickjacking targets.
- **Header-absence alone is NOT a finding.** SameSite cookies, framebusting JS, or the lack of any sensitive framed action can each fully defeat it — which is why Step 2 is mandatory.

## Proof Requirements

A valid clickjacking report shows: (1) the target page rendered inside an attacker-controlled iframe in a real browser, (2) a sensitive state-changing action reachable by a framed click while the victim is authenticated (cookies survive the cross-site context), and (3) a screenshot/recording of the overlay. Reporting missing headers with no working frame PoC is a documentation-quality issue, not a vulnerability.

<!-- VULNIX-ADDED: iframe sandbox="allow-forms allow-scripts" JS framebuster defeat & weak frame-ancestors checks -->
### Framebuster Defeat (`sandbox`) & Weak `frame-ancestors` Checks
- **Defeating JS framebusters (`if (top !== self)`)**: When a page lacks `X-Frame-Options` / `CSP frame-ancestors` and relies solely on JS `top.location = self.location` framebusting, test embedding it with `<iframe sandbox="allow-forms allow-scripts" ...>` (omitting `allow-top-navigation`), which blocks the framebuster navigation while keeping the UI interactive.
- **Weak `CSP frame-ancestors`**: Check for overly broad `frame-ancestors https:` or `*.target.example` (chainable with subdomain takeover or XSS).

<!-- VULNIX-ADDED: Class-specific System One verification criteria -->
## Verification (System One)

- **Missing Headers Alone Are NOT a Finding**: Prove in a real browser that (1) the target page renders in an attacker-origin iframe, (2) the victim session cookies survive cross-site framing (not blocked by `SameSite=Lax`/`Strict`), and (3) clicking executes a concrete state-changing action.
- No finding from this skill is reported as confirmed until it also passes the triage-validation 7-Question Gate.

<!-- VULNIX-ADDED: Authorized scope and class-specific safety boundaries -->
## Boundaries

- Follow `scope.md` strictly. Test framed state-changing PoCs exclusively against your own test accounts.

<!-- VULNIX-ADDED: Worked Vulnix confirmed finding example -->
<!-- VULNIX-ADDED: sub-agent mapping -->
## Sub-Agent Mapping
- **recon-agent:** Audits `X-Frame-Options` and CSP `frame-ancestors` across sensitive state-changing pages (account delete, email/2FA change, OAuth consent).
- **test-agent:** Builds minimal `<iframe>` PoCs targeting high-value authenticated actions and tests `sandbox` / frame-buster bypasses.
- **verification-agent:** Runs this skill's `## Verification (System One)` section, then the `triage-validation` 7-Question Gate, before any finding is confirmed.
- **report-agent:** Not applicable — findings flow to `report-writing` (or `redteam-report-template` / `bugcrowd-reporting`) after `verification-agent` confirms them.

## Example Output

- **Type**: Clickjacking on 2FA Disable Confirmation Page (CWE-1021)
- **Endpoint/Target**: `https://app.target.example/settings/security/disable-2fa`
- **Evidence**: Both `X-Frame-Options` and `CSP frame-ancestors` are absent, and session cookie is `SameSite=None; Secure`. Framing the page in a cross-origin `opacity: 0.1` iframe while logged in as `qa-alice` allowed clicking "Confirm Disable 2FA", confirmed via `GET /api/v1/me` (`mfa_enabled: false`).
- **Severity**: Medium (CVSS 5.4) — Authenticated cross-origin UI redressing of security settings.
- **Reproduction Steps**:
  1. Authenticate as `qa-alice` and open the cross-origin iframe PoC.
  2. Click the aligned overlay button and confirm `mfa_enabled` changes to `false`.

<!-- VULNIX-ADDED: Vulnix sub-agent phase mapping -->
