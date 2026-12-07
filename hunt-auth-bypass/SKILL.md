---
name: hunt-auth-bypass
description: "Use when testing custom/SSO logins, legacy protocol endpoints (`/xmlrpc.php`, `/_vti_bin/Authentication.asmx`, `/rest/auth/1/session`), cross-portal token/cookie reuse, Duende BFF `UserOrClient` routes, or function-level missing auth middleware."
sources: github, hackerone_public, github_security_lab, projectdiscovery_research
report_count: 5
---

# Hunt Auth Bypass — Cross-Protocol Authentication & BFLA

## Objective
Identify and prove authentication bypasses and broken function-level authorization (BFLA) across custom/SSO portals, legacy protocol endpoints, cross-portal token trust boundaries, and Duende BFF deployments.

## When To Use
- **Use when:**
  - Target uses branded/SSO logins alongside legacy protocol endpoints (WordPress `/xmlrpc.php`, SharePoint `/_vti_bin/Authentication.asmx`, Jira `/rest/auth/1/session`, Drupal `/user/login?_format=json`, Exchange `/EWS/Exchange.asmx`, Spring `/actuator/*`).
  - Partner/reseller portals share session cookies or JWTs with main admin portals, or Duende BFF routes use `UserOrClient` / wildcard cookie domains.
  - Privileged/admin API routes (`/api/admin/export`, `/delete`, `/reset`) may lack auth or role middleware (sibling-function BFLA).
- **Do NOT use when:**
  - Performing deep standalone SAML XML Signature Wrapping / comment injection / XXE-in-assertion testing (use `hunt-saml`).
  - Performing standalone JWT signature/key math (`alg:none`, `kid`/`jku`, RS256->HS256) outside an SSO/portal bypass chain (use `hunt-jwt-crypto`).
  - Testing object-level ownership (`id=` substitution) between same-role accounts (use `hunt-idor`).

## Workflow Steps

### 1. Map Auth Entry Points & Probe Legacy-Protocol Matrix
1. Spider main login, admin login, partner portals, mobile APIs, `robots.txt`, and JS bundles (`SAMLResponse`, `RelayState`, `onelogin`, `shibboleth`).
2. Check the **Legacy-Protocol Matrix** whenever a branded UI enforces SSO/MFA/CAPTCHA:
   - **WordPress:** `/xmlrpc.php` (`system.listMethods`, `wp.getUsersBlogs`, `system.multicall`), `/?rest_route=/wp/v2/users`
   - **SharePoint:** `/_vti_bin/Authentication.asmx` (`Mode` + `Login`), `/_vti_bin/_vti_aut/author.dll`, `/_api/contextinfo`
   - **Atlassian:** `/rest/auth/1/session`, `/rest/api/2/myself`
   - **Drupal/Joomla:** `/jsonapi/`, `/user/login?_format=json`, `/administrator/index.php?option=com_login`
   - **Exchange/Citrix/F5/ASP.NET/Spring/Jenkins/GitLab/TeamCity/Tomcat/WebLogic/EBS:** `/EWS/Exchange.asmx`, `/vpn/index.html`, `/mgmt/tm/util/bash`, `*.asmx?WSDL`, `/actuator/*`, `/script`, `/api/v3/*`, `/manager/html`, `/console/login/LoginForm.jsp`, `/OA_HTML/AppsLogin`.
3. Probe legacy endpoint anonymously, test synthetic credentials for differential responses, and verify absence of rate limit/lockout (10-request burst).

### 2. Cross-Portal Token Reuse, SAML/JWT Edge & Duende BFF
- **Cross-portal reuse:** Obtain token/cookie from partner portal and replay against `admin.target.com`.
- **SAML / JWT / SSH-CA:** Test unsigned SAML assertions, XML parser differentials (`CVE-2025-25291/25292`), encrypted-assertion bypass (`CVE-2024-4985`), domain control-char bypass (`H1 #2101076`), cross-IdP assertion reuse, JWT `aud` bypass (`CVE-2023-22482`), and Git SSH-CA principal forgery (`H1 #1901040`).
- **Duende BFF (2024–2026):**
  1. `UserOrClient` YARP routes attaching M2M service-account tokens to unauthenticated callers (`CVE-2024-51987` family).
  2. Wildcard `Domain=.example.com` + `SlidingExpiration=true` session fixation via subdomain takeover (`hunt-subdomain`).
  3. `GET /bff/user` claim disclosure (`X-CSRF: 1`).

### 3. Function-Level Access Control (Sibling-Function BFLA)
- Enumerate admin route families (`/api/admin/users`, `/export`, `/delete`, `/reset`, GraphQL admin queries) and replay from a regular low-privilege session and unauthenticated session.

### 4. Disclosed Citations & Chains
- Citations: GitHub Enterprise (`CVE-2025-25291/25292`, `CVE-2024-4985`), Uber (`H1 #223014` $8.5k, `H1 #138869` $7k), Slack ($3k), HackerOne (`H1 #2101076`), 8x8/Jitsi (`H1 #1210502`), Argo CD (`CVE-2023-22482`, $2.4k), HackerOne TrustHub GraphQL BFLA (CVSS 8.7).
- Chains: `hunt-idor`, `hunt-ato`, `hunt-sharepoint`, `hunt-csrf`, `hunt-subdomain`, `security-arsenal`.

## Verification (System One)
1. **Layer-Ordering Trap Check:** Never infer auth bypass from a malformed-body `400` validation error; re-test with a minimal well-formed `{}` body to confirm whether auth actually ran (`401`/`403`) before business logic.
2. **Concrete Privilege / Auth Proof:** Confirm actual authentication as another user, unauthenticated access to protected data/actions, or low-priv access to an admin function (comparing body against unauthenticated/low-priv negative controls — never `200 OK` or username enumeration alone).
3. **No finding from this skill is reported as confirmed until it also passes the `triage-validation` 7-Question Gate.**

## Boundaries
- **Authorized scope only:** Test only authorized portals, accounts, and endpoints.
- **Non-destructive proof:** Use read-only privileged endpoints or synthetic test-account actions to prove bypass; never modify production admin settings or brute-force real user accounts.

<!-- VULNIX-ADDED: sub-agent mapping -->
## Sub-Agent Mapping
- **recon-agent:** Maps protected routes, legacy SOAP/XMLRPC/admin endpoints, JWT/session headers, and proxy routing layers (`X-Original-URL`, `X-Rewrite-URL`).
- **test-agent:** Tests path-normalization bypasses, HTTP verb/content-type confusion, IP-header spoofing, `alg=none`/claim tampering, and legacy-protocol auth bypasses.
- **verification-agent:** Runs this skill's `## Verification (System One)` section, then the `triage-validation` 7-Question Gate, before any finding is confirmed.
- **report-agent:** Not applicable — findings flow to `report-writing` (or `redteam-report-template` / `bugcrowd-reporting`) after `verification-agent` confirms them.

## Example Output
```markdown
## Confirmed Finding: Missing Role Middleware on `/api/admin/export` (BFLA)
- **Type:** Broken Function-Level Authorization / Auth Bypass
- **Endpoint/Target:** `GET https://app.target.local/api/admin/export`
- **Evidence:** Sibling route `/api/admin/users` returned `403 Forbidden` for regular User A (`role=member`), whereas `/api/admin/export` returned `200 OK` with admin-only export metadata. Unauthenticated request returned `401`.
- **Severity:** High (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`)
- **Reproduction steps:**
  1. Authenticate as low-privilege Account A (`role=member`).
  2. Send `GET /api/admin/users` -> confirm `403 Forbidden`.
  3. Send `GET /api/admin/export` with Account A's token -> observe `200 OK` with protected admin data.
```
