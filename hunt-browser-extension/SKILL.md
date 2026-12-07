---
name: hunt-browser-extension
description: >
  Use when auditing or hunting vulnerabilities in Chrome, Edge, Firefox, or Safari browser extensions (Manifest V2/V3) — including over-privileged manifest permissions, content-script DOM XSS, `externally_connectable` / `window.postMessage` bridges, `web_accessible_resources` leaks, and background/service-worker secret exposure. Do not use for standard web application XSS (use hunt-xss) or non-extension web DOM bugs (use hunt-dom).
sources: vulnix_original
report_count: 0
---

# Hunt Browser Extension — Extension Security Assessment

## Objective

Identify and prove exploitable security flaws in browser extensions (MV2/MV3) where untrusted web pages or external origins can abuse privileged extension APIs, execute scripts in privileged extension contexts, leak sensitive tokens/storage, or hijack `postMessage` / `externally_connectable` bridges.

## When To Use

- **Use when:**
  - Engagement scope (`scope.md`) includes a first-party browser extension (Chrome `.crx`/unpacked directory, Firefox `.xpi`, or source repository).
  - A web application communicates with a companion browser extension via `window.postMessage`, `CustomEvent`, `chrome.runtime.sendMessage`, or `externally_connectable`.
  - Auditing `manifest.json`, `content_scripts`, `background` / `service_worker`, `popup`/`options` pages, or `web_accessible_resources`.
- **Do NOT use when:**
  - The target is purely a web application with no browser extension surface (use `hunt-xss` or `hunt-dom`).

## Workflow Steps

### 1. Manifest & Attack-Surface Triage (`manifest.json`)
- Inspect `manifest_version` (MV2 vs. MV3), `permissions`, `host_permissions` (e.g., `<all_urls>`, `*://*/*`), `content_security_policy`, `web_accessible_resources`, and `externally_connectable`:
  - **Over-broad host permissions:** `<all_urls>` or wildcard patterns expose every visited origin to content-script injection bugs.
  - **`externally_connectable.matches`:** Wildcard subdomains (`https://*.target.com/*`) or third-party origins allow any compromised/attacker-controlled page matching the pattern to invoke `chrome.runtime.onMessageExternal`.
  - **`web_accessible_resources`:** Any HTML/JS page listed here can be framed or loaded by arbitrary websites (in MV2 without `use_dynamic_url`; in MV3 check `matches` scoping). Predictable extension IDs enable fingerprinting and clickjacking/XSS chaining.
  - **CSP weaknesses (MV2):** `unsafe-eval`, `unsafe-inline`, or allowlisted CDN hosts in `content_security_policy` enable script execution inside privileged `chrome-extension://` pages.

### 2. Content Script & Webpage Bridge Analysis
<!-- VULNIX-ADDED: Origin validation and DOM-sink audit across isolated worlds -->
- **Untrusted `window.postMessage` / `CustomEvent` Listeners:**
  - Search content scripts for `window.addEventListener("message", ...)`.
  - Check whether `event.origin` is strictly validated against an exact allowlist (not `indexOf`, `startsWith`, or regex without anchors) **and** whether `event.source === window` is checked when expecting same-page messages.
  - Trace `event.data` to dangerous sinks: `chrome.runtime.sendMessage(...)` (acting as a confused-deputy proxy to privileged background APIs), `innerHTML`, `eval`, or `chrome.storage` writes.
- **DOM Data Trust Issues:**
  - Content scripts share the DOM with untrusted web pages. Audit where content scripts read DOM attributes, `innerText`, `dataset`, or `location.href` and pass them into `innerHTML` or privileged `fetch()` calls carrying extension cookies/tokens.

### 3. Background Script / Service Worker & Privileged APIs
- Audit `chrome.runtime.onMessage` and `chrome.runtime.onMessageExternal` handlers:
  - Does the handler verify `sender.id`, `sender.origin`, or `sender.tab.url` before performing privileged actions (reading `chrome.cookies`, `chrome.tabs.captureVisibleTab`, `chrome.downloads`, `chrome.storage.local`, or making authenticated API requests)?
  - Can a malicious webpage send a crafted message via a content-script relay to trigger arbitrary `fetch(msg.url)` (extension-level SSRF/CSRF with victim cookies) or `chrome.tabs.create({ url: "javascript:..." })` / `chrome.scripting.executeScript`?

### 4. Storage, Secrets & UXSS / SOP Bypass Verification
<!-- VULNIX-ADDED: Storage secret audit & PoC harness for extension privilege escalation -->
- **Hardcoded Secrets & Sensitive Storage:** Check `chrome.storage.local` / `chrome.storage.sync` and bundled JS for hardcoded API keys, OAuth client secrets, or unencrypted bearer tokens accessible to XSS inside any `chrome-extension://` page.
- **Controlled PoC Proof:**
  - Host a minimal HTML PoC page on an unprivileged test origin (`http://attacker.local:8080/poc.html`) that interacts with the extension via `postMessage`, `chrome.runtime.sendMessage(EXT_ID, ...)`, or an exposed `web_accessible_resource` iframe.
  - Prove concrete privilege escalation (e.g., reading a victim's cross-origin token/cookie from `chrome.storage` or executing script in an extension origin), not just theoretical "broad permissions" warnings.

## Verification (System One)

1. **Concrete Privilege Boundary Crossing:** Demonstrate an unprivileged webpage or external origin triggering a privileged extension action, executing JavaScript in a `chrome-extension://` origin, or reading sensitive cross-origin/storage data — do not report broad `manifest.json` permissions alone without an exploitable sink.
2. **Exact Origin/Sender Check Failure:** Document the missing or bypassable `event.origin` / `sender.origin` / `externally_connectable` check and show the working PoC HTML/JS interaction in a real browser.
3. **No finding from this skill is reported as confirmed until it also passes the `triage-validation` 7-Question Gate.**

## Boundaries

- **Authorized scope only:** Audit only extensions explicitly listed in `scope.md`.
- **Local/controlled PoC only:** Test extension PoCs against your own browser profile and test accounts; never distribute malicious extension updates or hijack real user sessions.
- **No theoretical manifest-only reports:** Broad `host_permissions` without a reachable vulnerability is informational hardening advice, not a confirmed vulnerability.

## Sub-Agent Mapping
- **recon-agent:** Unpacks and parses `manifest.json`, maps `content_scripts`, `web_accessible_resources`, `externally_connectable`, and `postMessage` / `onMessageExternal` listeners.
- **test-agent:** Traces untrusted inputs from web pages/DOM into privileged background APIs, storage, and `chrome-extension://` HTML sinks, and builds a minimal local PoC page.
- **verification-agent:** Runs this skill's `## Verification (System One)` section, then the `triage-validation` 7-Question Gate, before any finding is confirmed.
- **report-agent:** Not applicable — findings flow to `report-writing` after `verification-agent` confirms them.

## Example Output

```markdown
## Confirmed Finding: Missing Origin Check in `onMessageExternal` Enables Cross-Origin Token Theft
- **Type:** Browser Extension Privilege Escalation (Confused Deputy / Token Disclosure)
- **Endpoint/Target:** `background.js` (`chrome.runtime.onMessageExternal`) in Target Extension v2.4.1 (`manifest.json` -> `externally_connectable: ["https://*.target.local/*"]`)
- **Evidence:** `onMessageExternal` accepts `{ action: "getAuthToken" }` from any `*.target.local` origin and returns `chrome.storage.local.get("access_token")` without validating `sender.origin` against the auth host. From a controlled HTML page on a secondary/XSS-capable `sandbox.target.local` origin, `chrome.runtime.sendMessage(EXT_ID, { action: "getAuthToken" }, cb)` retrieved the victim's live bearer token.
- **Severity:** High (`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N`)
- **Reproduction steps:**
  1. Install Target Extension v2.4.1 in Chrome and sign in on `app.target.local` so `access_token` is populated in `chrome.storage.local`.
  2. Open a controlled test page on an `externally_connectable`-matched origin (`https://sandbox.target.local/poc.html`) that calls `chrome.runtime.sendMessage(EXT_ID, { action: "getAuthToken" }, console.log)`.
  3. Observe the extension returning the active `access_token` to the unprivileged page.
```
