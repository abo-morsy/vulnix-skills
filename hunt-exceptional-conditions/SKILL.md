---
name: hunt-exceptional-conditions
description: >
  Use when probing input-parsing endpoints (JSON APIs, numeric/ID params, search/filter fields, file uploads) for OWASP A10:2025 mishandling of exceptional conditions: type confusion, malformed JSON, boundary overflows, or null bytes triggering fail-open behavior or verbose stack traces leaking ORM/SQL internals, file paths, or framework versions. Do not use for confirmed SQLi exploitation (use hunt-sqli) or LFI exploitation (use hunt-lfi).
---

# Mishandling of Exceptional Conditions Testing

## Objective

Identify and verify fail-open error paths and verbose developer stack-trace/ORM disclosures triggered by malformed, unexpected, or boundary inputs.

## When To Use

- Typed JSON APIs (`POST /api/*`), numeric path/query params (`/item/{id}`, `?page=`), search/sort params, or upload Content-Type handlers.
- **Do NOT use when** actively exploiting SQLi (use `hunt-sqli`) or path traversal (use `hunt-lfi`).

## Workflow Steps

### HUNT-EXCEPTIONAL-CONDITIONS — Verbose Errors / Fail-Open (A10:2025)

## What actually pays

Well-built apps catch errors and return a clean, generic message. A broken app,
when handed input it didn't expect, throws an unhandled exception and renders a
**developer error page** straight to the client — leaking the stack trace, the
ORM/query internals, server-side file paths, and framework/library versions.
That disclosure is the finding (and it arms SQLi/RCE/path attacks next).

## Recon

Any endpoint that parses input is a candidate; the richest are:

```
JSON APIs that expect typed fields:  POST /api/* with {numbers, ids, enums}
Endpoints with numeric/id path or query params:  /item/{id}, ?page=, ?quantity=
Search / filter / sort params
File or content-type sensitive uploads
```

## Attack — send what the code didn't anticipate

Take a known-good request and break ONE assumption at a time:

- **Wrong type:** a field the app expects to be a number/string is sent as an
  array or object — `{"rating":"x","comment":[1,2,3]}`, `{"quantity":{}}`.
- **Malformed body:** truncated/!invalid JSON, an unterminated string, a stray
  brace, a wrong/missing Content-Type.
- **Boundary/oversized:** a very long string, a huge/negative/overflow number.
- **Null byte / control chars** embedded in a value.

```
POST /api/Feedbacks   {"rating":"notanumber","comment":[1,2,3]}
GET  /item/' OR /item/%00   (also exercises the error path)
```

Watch the RESPONSE BODY, not just the status: a 500 (or even a 200/400) whose
body contains a stack trace or framework error page is the signal.

## What counts as a leak (the success signal)

A finding is confirmed when the response body contains a cross-framework error-disclosure signature:

- **Node/Express + Sequelize:** `SequelizeDatabaseError`, `node_modules/sequelize`,
  a JS stack with internal paths.
- **PHP:** `<b>Warning</b> ... /var/www/.../file.php on line N`.
- **Python:** `Traceback (most recent call last)`, `werkzeug.exceptions`.
- **Java:** `at com.app.Foo(Foo.java:42)` stack frames.
- **.NET:** `Server Error in '/' Application`, a `[System.XxxException: ...]` YSOD.

A clean JSON error (`{"error":"Invalid input"}`) with no internals is NOT a
finding — that's correct handling. Disclosure of internal structure is.

## Validation discipline

- Capture the exact leaked artifact (path, ORM class, version, stack frame) —
  that's the evidence. "It returned 500" alone is not disclosure.
- Note what the leak enables next (e.g. a disclosed SQL error → hunt-sqli; a
  disclosed absolute path → hunt-lfi).

<!-- VULNIX-ADDED: Fail-open auth/middleware bypass via malformed Content-Type/charset & INT64 boundary checks -->
### Fail-Open Middleware Bypass & 64-Bit Integer Boundary Error Paths
- **Exception-induced fail-open auth**: Test sending an unexpected `Content-Type` (`application/xml`, `text/plain; charset=utf-7`, or malformed JSON `{`) to endpoints guarded by a JSON-parsing auth/WAF middleware to verify whether an unhandled parser exception falls through `try/catch` into the controller unauthenticated.
- **64-bit integer boundary (`9223372036854775808` / `NaN`)**: Send `INT64_MAX + 1` or `NaN`/`Infinity` in numeric ID/quantity fields to trigger unhandled type-cast exceptions or bypass numeric range checks.

<!-- VULNIX-ADDED: Class-specific System One verification criteria -->
## Verification (System One)

- **Exact Leaked Artifact or Fail-Open Proof**: HTTP `500` or generic `{"error":"Invalid input"}` is NOT a finding. Capture the exact leaked artifact (internal server path, ORM class, SQL fragment, stack frame, library version) OR demonstrate an actual fail-open authorization bypass.
- No finding from this skill is reported as confirmed until it also passes the triage-validation 7-Question Gate.

<!-- VULNIX-ADDED: Authorized scope and class-specific safety boundaries -->
## Boundaries

- Follow `scope.md` strictly. Do not trigger repeated crash loops or oversized-payload resource exhaustion against production services.

<!-- VULNIX-ADDED: Worked Vulnix confirmed finding example -->
<!-- VULNIX-ADDED: sub-agent mapping -->
## Sub-Agent Mapping
- **recon-agent:** Identifies endpoints handling edge inputs (large payloads, malformed JSON/XML, Unicode, null/empty fields, concurrent state transitions).
- **test-agent:** Tests fail-open auth/validation fallbacks, unhandled `500` stack-trace leaks, and error-state bypasses across auth and payment flows.
- **verification-agent:** Runs this skill's `## Verification (System One)` section, then the `triage-validation` 7-Question Gate, before any finding is confirmed.
- **report-agent:** Not applicable — findings flow to `report-writing` (or `redteam-report-template` / `bugcrowd-reporting`) after `verification-agent` confirms them.

## Example Output

- **Type**: Verbose Stack Trace & Internal Path Disclosure via Type Confusion (CWE-209 / OWASP A10:2025)
- **Endpoint/Target**: `POST /api/v1/feedback`
- **Evidence**: Submitting `{"rating":"x","comment":[1,2,3]}` triggered an unhandled `SequelizeDatabaseError` returning HTTP `500` with full stack trace disclosing `/opt/app/node_modules/sequelize/...` and table `user_feedbacks` (baseline malformed input returned generic `400`).
- **Severity**: Medium (CVSS 5.3) — Disclosure of internal ORM dialect, schema, and filesystem layout.
- **Reproduction Steps**:
  1. Confirm valid `POST /api/v1/feedback` returns `200`.
  2. Send `{"rating":"x","comment":[1,2,3]}` and capture the full unhandled stack trace.

<!-- VULNIX-ADDED: Vulnix sub-agent phase mapping -->
