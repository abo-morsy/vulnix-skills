---
name: evidence-hygiene
description: "Use BEFORE capturing any PoC screenshot, exporting a HAR/PCAP/Burp artifact, or attaching evidence containing session cookies, Authorization headers, or other-user PII to a finding report."
sources: community, operator_experience
---

# Evidence Hygiene — PoC Capture & Redaction Discipline

## Objective
Ensure every PoC artifact (screenshot, HAR, PCAP, Burp export, console output) proves the vulnerability cleanly for triage while preventing accidental leakage of live session cookies, tokens, credentials, or third-party PII.

## When To Use
- **Use when:**
  - Preparing to capture screenshots, HAR files, PCAPs, or Burp Repeater/Intruder outputs for a validated finding.
  - Redacting session cookies, JWTs, `Authorization` headers, or another user's PII in IDOR/ATO PoCs.
  - Rotating test-account credentials after submitting a report.
- **Do NOT use when:**
  - Deciding whether a finding is valid or submittable (use `triage-validation` first).
  - Drafting the narrative report body or selecting Bugcrowd VRT categories (use `report-writing` or `bugcrowd-reporting`).

## Workflow Steps

### 1. Classify Sensitive Data Before Capture
| Category | Examples | Treatment |
|---|---|---|
| **Your-account secrets** | Session cookies, OAuth tokens, refresh tokens, API keys | Always redact (even in private attachments). |
| **Other users' PII** | Real names, emails, phones, addresses, faces, account IDs | Redact unless proving cross-account impact; mask faces and minimize exposure. |
| **Triager-useful metadata** | Trace IDs (`x-datadog-trace-id`), request IDs, server timestamps, your test UID/email, response shapes | **Leave visible** to aid log correlation and reproduction. |
| **Throwaway test passwords** | Temporary test account passwords | Acceptable only if rotated immediately after submission. |

### 2. Cookie Redaction Protocol
- **Must mask:** Session cookies (`authn`, `session`, `sid`, `__Secure-id`), session-bound `csrf-token`, `Authorization` (Bearer/JWT), `Cookie`, and `Set-Cookie` headers.
- **Safe to leave visible:** Bot/analytics cookies (`__cf_bm`, `_cfuvid`, `_ga`), trace IDs, `Server`/`X-Frame-Options` headers, and your test alias UID/email.
- **Redaction methods:**
  - *Method A (preferred):* Avoid capturing cookies (`credentials: 'include'` in DevTools Console; drag Burp Repeater divider down to hide request body; capture only Intruder Results table).
  - *Method B:* Black-bar cookie values in Preview / Snip & Sketch / Burp Match-and-Replace.
  - *Method C:* Sanitize raw text/HARs with `jq`.
- **Pre/Post-screenshot checklist:** Collapse Network Headers, hide Burp Request panel, close Storage->Cookies tab, ensure no "Copy as cURL" or URL-bar token is visible, then grep/inspect full-resolution capture for the first 6 characters of your cookie value.

### 3. PII Black-Bar Protocol (IDOR / Cross-Account PoCs)
- Mask victim first/last name, email local-part, phone last 7 digits, street address, birth year, government IDs, and faces.
- Leave visible: JSON key names, redacted shape (`"email": "<REDACTED>@example.com"`), attacker UID/email, endpoint URL, method, and trace ID. Note the redaction explicitly in the PoC body and offer unredacted artifacts privately on the platform thread if requested.

### 4. HAR, PCAP & Burp Export Sanitization
- **HAR sanitization:**
  ```bash
  jq '.log.entries |= map((.request.headers |= map(if .name | ascii_downcase | IN("cookie","authorization","x-csrf-token") then .value="<REDACTED>" else . end)) | (.response.headers |= map(if .name | ascii_downcase | IN("set-cookie") then .value="<REDACTED>" else . end)) | (.request.cookies |= map(.value="<REDACTED>")) | (.response.cookies |= map(.value="<REDACTED>")))' exported.har > exported.sanitized.har
  ```
  Verify with `grep -i 'authn\|"cookie"\|authorization' exported.sanitized.har | head -20`.
- **PCAP/PCAPNG:** Filter in Wireshark (`File -> Export Specified Packets` — display filter alone does not remove packets), trim to the PoC window, verify no unrelated hosts or cookie substrings remain.
- **Burp exports:** Never attach raw `.burp` project files. Export only the specific PoC request/response items, decode any base64 bodies to strip `Cookie`/`Authorization`, and verify host list.

### 5. Burp & Chrome DevTools Capture Discipline
- **Burp:** Use Repeater response panel (cookie hidden) or Intruder Results table (`Request#`, `Payload`, `Status code`, `Response received`, `Length`). Avoid Proxy HTTP history screenshots.
- **DevTools Console:** Use `fetch(..., {credentials: 'include'})` + single-line `console.log("LABEL:", JSON.stringify(j))`; clear console (`Cmd+K` / `Ctrl+L`) between steps; type `allow pasting` before taking screenshots.
- **5-Step State-Change Capture Order:** (1) Pre-state true -> (2) Bug execution -> (3) Negative post-state -> (4) Positive post-state -> (5) Out-of-band inbox check, using `{finding-#}-step{step-#}-{description}.png` in one sitting.

### 6. Post-Submission Hygiene
1. Log out and log back in (rotates session cookie) and change test-account password.
2. Store unredacted artifacts locally in restricted/encrypted storage; never email them.
3. Maintain confidentiality; quarterly sweep `~/security-research/` and `~/Downloads/`.

## Verification (System One)
Before attaching any evidence artifact to a report, verify all of the following:
1. Full-resolution inspection confirms zero occurrences of the first 6 characters of any live session cookie, `Authorization` token, or unredacted third-party PII.
2. Sanitized HAR/PCAP/Burp exports contain only the authorized target host and PoC flow.
3. The redacted artifact still preserves sufficient triager-verifiable proof (attacker UID, endpoint, response shape, trace ID, and state transition).
4. **No finding from this skill is reported as confirmed until it also passes the `triage-validation` 7-Question Gate.**

## Boundaries
- **Authorized scope only:** Never capture or retain traffic from out-of-scope hosts in PoC exports.
- **Privacy & minimal exposure:** Never share unredacted victim PII or live credentials in screenshots, public/private attachments, or email.
- **No self-certification:** Evidence hygiene prepares proof artifacts; it does not validate vulnerability existence on its own.

<!-- VULNIX-ADDED: sub-agent mapping -->
## Sub-Agent Mapping
- **recon-agent:** Not applicable — this skill operates strictly during post-test validation.
- **test-agent:** Not applicable — `test-agent` hands candidate PoCs off to `verification-agent` for this skill.
- **verification-agent:** Enforces raw HTTP capture, timestamping, screenshot clarity, and strict PII/credential/token redaction across all confirmed finding artifacts before reporting.
- **report-agent:** Not applicable — verified outputs flow to `report-writing` once `verification-agent` clears them.

## Example Output
```markdown
## Evidence Package Ready (Sanitized)
- **Type:** Sanitized PoC Evidence Artifact (IDOR)
- **Endpoint/Target:** `GET https://api.target.local/v1/users/99887766/profile`
- **Evidence:** `04-step1-idor-profile-redacted.png` (victim PII fields black-barred as `<REDACTED>`; attacker `uid=12345678`, `x-request-id: req-88a1`, and JSON structure preserved) + `idor.sanitized.har` (verified zero Cookie/Authorization leaks).
- **Severity:** High (per `triage-validation` 7Q Gate)
- **Reproduction steps:**
  1. Attach `04-step1-idor-profile-redacted.png` and `idor.sanitized.har`.
  2. Reference attacker UID `12345678` vs victim UID `99887766` and note that unredacted proof is available privately on the submission thread.
  3. Rotate test account session/password immediately after submission.
```
