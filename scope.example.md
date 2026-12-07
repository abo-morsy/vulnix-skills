# Engagement Scope (`scope.md`) — Example Template

> Copy this file to `scope.md` in your active engagement workspace before running any `vulnix-skills` workflow.

## Engagement Metadata
- **Client / Target:** Example Corp
- **Engagement Type:** Authorized External Penetration Test / Red Team
- **Window:** YYYY-MM-DD to YYYY-MM-DD (UTC)

## In-Scope Assets
- `*.client.example`
- `api.client.example`
- `203.0.113.0/24`

## Out-of-Scope / Exclusions
- `status.client.example` (third-party hosted)
- Denial of Service (DoS), volumetric flooding, and automated scanners above rate caps
- Social engineering / phishing unless explicitly authorized in writing
- Third-party SaaS providers (Stripe, Salesforce, etc.)

## Rate Limits & Operational Rules
- **Max Request Rate:** `10 req/sec` (`-rl 10`)
- **Credential / Lockout Cap:** Max `1–2` attempts per user lifetime (serial only)
- **Test Accounts:** Dedicated `Account A` and `Account B` only for access-control / IDOR verification
- **Data Minimization:** Stop at minimum proof (`<= 3` sample records or `totalCount`); redact all tokens/PII per `evidence-hygiene`.
