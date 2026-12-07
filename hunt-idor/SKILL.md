---
name: hunt-idor
description: "Use when endpoints expose object identifiers (`id=`, `_id=`, `uuid=`, `/api/v1/{resource}/{id}`, GraphQL `node(id:)` / GIDs, or `org_id`/`tenant_id`) across authenticated user or multi-tenant boundaries."
sources: github, hackerone_public
report_count: 39
---

# Hunt IDOR — Insecure Direct Object Reference (BOLA)

## Objective
Identify and prove Broken Object Level Authorization (IDOR / BOLA) vulnerabilities where an authenticated attacker (or cross-tenant user) reads, modifies, or deletes resources owned by another user or organization.

## When To Use
- **Use when:**
  - REST, GraphQL, or mobile API endpoints accept object identifiers (`id`, `_id`, `uuid`, `migration_id`, `order_id`, `thread_id`, `org_id`, `gid://...`).
  - Multi-tenant SaaS, billing/invoicing, messaging, or team-management APIs isolate users by `user_id` or `tenant_id`.
  - Testing CRUD operations across `GET`, `POST`, `PUT`, `PATCH`, and `DELETE`.
- **Do NOT use when:**
  - Testing missing authentication or missing role/function-level middleware on admin-only routes without object IDs (use `hunt-auth-bypass`).
  - Testing GraphQL schema/batching/introspection issues unrelated to object ownership (use `hunt-graphql`).

## Workflow Steps

### 1. Map Object References & Set Up Two Accounts
1. Browse all features as **User A (Resource Owner)** and capture requests containing `id=`, `_id=`, `uuid=`, `/v1/{noun}/{id}`, `org_id`, `tenant_id`, or GraphQL `node(id:)`.
2. Classify ID formats: sequential integers (±1, ±100), UUIDs (harvest from other responses/emails/JS bundles), hashed/base64 IDs (`echo "dXNlcl8xMjM0NQ==" | base64 -d`).
3. Create **User B (Attacker Account)** at the same privilege level (and a separate org account for cross-tenant tests).

### 2. Replay & Method-Tamper Across Ownership Boundaries
```bash
# 1. Fetch User A's resource as User A
curl -s -H "Cookie: session=USER_A_SESSION" https://target.com/api/v1/invoices/12345
# 2. Replay identical request with User B's session
curl -s -H "Cookie: session=USER_B_SESSION" https://target.com/api/v1/invoices/12345
# 3. Test all HTTP verbs (GET, POST, PUT, PATCH, DELETE) and GraphQL mutations
```
- **Bypasses:** Check older API versions (`/v1/` vs `/v2/`), nested JSON `{"data":{"id":"VICTIM_ID"}}`, HPP `?id=own&id=victim`, parameter aliases (`user_id`/`userId`/`uid`/`account`), and indirect references (`?sort=id`, `?filter[user_id]=`).
- **Source grep:** `grep -r "findById\|findOne\|getById" --include="*.js" .`, `grep -r "Model\.find(params" --include="*.js" .`.

### 3. High-Value IDOR Chains
1. **Email-Change IDOR (`PUT /api/users/{id}/email`) + Password Reset -> ATO** (`hunt-ato`).
2. **File-Download IDOR + Filename `Content-Disposition` -> XSS -> Session Theft** (`hunt-xss`).
3. **GraphQL `node(id:)` GID + Relay Relation Traversal -> Mass Cross-Tenant Exfil** (`H1 #2207248`, `H1 #1618347`).
4. **Team Member Add IDOR + Mass Assignment (`"role":"OWNER"`) -> Role Escalation** (`H1 #981472`, `H1 #1066203`).
5. **Soft-Delete IDOR + Post-Removal Token Validity -> Persistent Access** (`hunt-misc`).
6. **Double-IDOR (`/users/{id}/orders` -> `/orders/{order_id}/refund`) -> Financial Impact** (`hunt-business-logic`).

## Verification (System One)
1. **Two-Account Gate (Mandatory for High/Critical):** Demonstrate with **two accounts you control** that Attacker **Account A** reads or mutates a resource belonging to Victim **Account B**, and show **B's actual data (or mutation effect) in A's response** — never a `200 OK` with empty array, redacted shell, or A's own data echoed back.
2. **Unauthenticated Control:** Verify whether an unauthenticated request is denied (`401`/`403`) so public resources are not misreported as IDOR.
3. **One-account limit:** Changing `id` without cross-account proof is only a primitive (Low at best), not a confirmed High/Critical IDOR.
4. **No finding from this skill is reported as confirmed until it also passes the `triage-validation` 7-Question Gate.**

## Boundaries
- **Authorized scope only:** Test cross-account access **exclusively** between test accounts you own/control inside authorized scope. Never access real users' PII or delete/corrupt production data.
- **Evidence redaction:** Apply `evidence-hygiene` PII/cookie black-bar rules before capturing or attaching IDOR responses.

<!-- VULNIX-ADDED: sub-agent mapping -->
## Sub-Agent Mapping
- **recon-agent:** Maps object-referencing endpoints (`/users/{id}`, UUIDs, filenames, GraphQL `node(id:)`) across two distinct test accounts (`Account A` and `Account B`).
- **test-agent:** Replays `Account B` object IDs with `Account A` credentials across `GET`/`PUT`/`PATCH`/`DELETE`, API versions, and parameter pollution.
- **verification-agent:** Runs this skill's `## Verification (System One)` section, then the `triage-validation` 7-Question Gate, before any finding is confirmed.
- **report-agent:** Not applicable — findings flow to `report-writing` (or `redteam-report-template` / `bugcrowd-reporting`) after `verification-agent` confirms them.

## Example Output
```markdown
## Confirmed Finding: Horizontal IDOR in `/api/v1/invoices/{id}`
- **Type:** IDOR (Broken Object Level Authorization)
- **Endpoint/Target:** `GET https://api.target.local/api/v1/invoices/12345`
- **Evidence:** Authenticated as Account B (`uid=2002`), requesting Invoice `12345` owned by Account A (`uid=1001`) returned `200 OK` with Account A's invoice JSON (`"owner_uid":1001`, PII redacted). Unauthenticated request returned `401`.
- **Severity:** High (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`)
- **Reproduction steps:**
  1. Authenticate as Account A and note owned `invoice_id=12345`.
  2. Authenticate as Account B in a fresh session and send `GET /api/v1/invoices/12345`.
  3. Observe `200 OK` returning Account A's invoice details instead of `403 Forbidden`.
```
