---
name: regression-hunting
description: >
  Use when re-testing a previously assessed target (continuous retainers or post-patch verification) using deterministic manifest diffing (cbh diff) to surface newly added subdomains/endpoints, tech-stack drift, status-code flips (403/401 to 200), and newly flagged secrets instead of re-scanning cleared surface. Do not use for initial baseline recon (use web2-recon) or standalone exploitation (hand off to hunt-*).
---

# Diff-Based Regression Hunting

## Objective

Focus re-testing and continuous security assessments on newly introduced or regressed surface by diffing deterministic recon snapshots (`cbh diff`).

## When To Use

- Re-testing a target after a deployment, patch verification, or scheduled retainer run via `recon/<target>/REGRESSION.md`.
- **Do NOT use when** running initial recon with no prior snapshot (use `web2-recon`) or actively exploiting a confirmed lead (hand off to `hunt-*`).

## Workflow Steps

### Regression Hunting: Diff-Based Re-Testing

Programs redeploy constantly. A fresh `cbh recon` on a target you tested last month
re-surfaces hundreds of hosts/endpoints you already cleared, burning tokens and time
re-reading dead surface. This skill flips the question from **"what's here?"** (first-run
recon) to **"what changed?"** (every re-run after that) — and the changed set is exactly
where undiscovered bugs concentrate, because it's the surface nobody (including you) has
tested yet.

## Why This Matters

- **New subdomain/endpoint** = genuinely untested surface, not re-covered ground.
- **Tech-stack drift** (nginx → nginx+php, React SPA gains a new API client) = the
  tech-specific skills that didn't apply last time might apply now.
- **Status-code flip** (403 → 200 on the same path) = a fix regressed, an auth gate was
  removed, or a feature flag flipped on. This is one of the highest-signal events in
  continuous bug hunting — it means something a human decided should be blocked is now
  open.
- **New flagged secret** = time-sensitive; verify and report immediately, don't batch it
  with the rest of the hunt.
- **Removed asset** = decommission signal, not an attack lead — note it, don't chase it.

## Deterministic Backing

The diff itself is **not** LLM judgment — it's a pure function over two JSON manifests
(`engine/diff.py`, unit-tested in `engine/test_diff.py`), the same trust model as
`engine/scope.py`. The LLM layer only decides *what to do* with the diff, never whether
something changed.

```bash
cbh diff target.com              # compare current recon/<target>/manifest.json against
                                  # the latest snapshot in recon/<target>/.snapshots/,
                                  # write recon/<target>/REGRESSION.md, save a new snapshot
cbh diff target.com --no-save    # dry run — diff without advancing the baseline
```

First run on a target: there's no prior snapshot, so everything is the baseline (not a
finding) — `cbh diff` says so explicitly and just stores the snapshot. Signal starts
appearing from the second run onward.

## Workflow

1. **Run recon as normal**: `/recon target.com` or `cbh recon target.com` — this
   refreshes `manifest.json` regardless of whether you've hunted this target before.
2. **Diff against history**: `/diff target.com` (or `cbh diff target.com` from a
   terminal). Read `recon/<target>/REGRESSION.md`.
3. **Triage the diff, cheapest-signal first:**
   - New flagged secrets → verify now, before anything else (time-sensitive).
   - Status-code flips (esp. 403/401 → 200) → re-test that exact path immediately; this
     is a regression in someone else's fix, often a quick, high-confidence report.
   - New ranked-surface entries → feed straight into `/hunt target.com --vuln-class
     <bug_classes from the diff>` instead of re-running the full surface.
   - Tech-stack drift → check `engine/skill_map.py`'s `TECH_SKILL` table for a
     newly-applicable tech-specific skill (e.g. target added Next.js → load
     `hunt-nextjs`).
   - New hosts with no ranked surface yet → run `/surface target.com` to rank them, then
     hunt P1.
4. **If the diff shows zero signal** (`cbh diff` reports "No change since the last
   snapshot"): the target hasn't moved. Don't re-run the full hunt — either move to a
   different target or widen recon (new subdomain sources, new crawl depth) before the
   next snapshot.

## Cadence

- **Continuous-scope / retainer programs**: run `/diff` on a schedule (daily/weekly) —
  this is the single highest-value recurring action on a program you've already cleared
  once, because it's nearly free (one recon run) and only ever surfaces genuinely new
  attack surface.
- **Point-in-time engagements**: run it before a second hunting session on the same target,
  even a few days later — programs redeploy faster than most hunters re-test.
- **After a disclosed fix**: if a program patches a reported bug, diff right after to see
  if the patch introduced a status-code flip elsewhere (patches regress siblings more
  often than operators expect — see the A→B signal table in `/chain`: "IDOR on `/v2/`" →
  "same IDOR on `/v1/` (missing fix)" is exactly this pattern, caught automatically here).

## Snapshot Hygiene

Snapshots live in `recon/<target>/.snapshots/*.json`, one per `cbh diff` run that didn't
pass `--no-save`. They're just copies of `manifest.json` at a point in time — safe to
delete individually (you lose that comparison point, nothing else) or prune by age. They
contain the same data as `manifest.json` itself (hosts, tech, ranked surface, secrets
metadata) — treat them with the same handling care as recon output (never commit a real
engagement's `recon/` directory to a public repo).

## What This Skill Does NOT Do

- It does not re-test anything itself — it tells you *where* to point `/hunt` next.
- It does not replace `/surface` — new hosts still need ranking; the diff just tells you
  which hosts are new.
- It is not a vulnerability scanner — a status-code flip or tech change is a **lead**,
  not a finding. Still run it through the normal hunt → `/chain` → `/validate` pipeline
  before it becomes a report.

<!-- VULNIX-ADDED: Content-Length / response-hash drift check on existing 200 endpoints & JS chunk-hash diffing -->
### Response-Hash Drift & JS Chunk-Hash Diffing
- **Existing `200` body drift**: Beyond `403 -> 200` status flips, watch `manifest.json` for significant `size_download` or `body_hash` changes on existing `200` API/config routes (e.g., an endpoint silently starting to return unredacted fields).
- **JS bundle hash rotation diff**: When `main.<hashA>.js` rotates to `main.<hashB>.js`, diff extracted route strings (`comm -23`) to surface newly shipped API endpoints immediately.

<!-- VULNIX-ADDED: Class-specific System One verification criteria -->
## Verification (System One)

- **A Diff Signal Is a Lead, Not a Finding**: A `403 -> 200` flip, new subdomain, or tech drift is NOT a confirmed bug until verified against a soft-404 control, reproduced via the owning `hunt-*` skill, and passed through `triage-validation`.
- No finding from this skill is reported as confirmed until it also passes the triage-validation 7-Question Gate.

<!-- VULNIX-ADDED: Authorized scope and class-specific safety boundaries -->
## Boundaries

- Follow `scope.md` strictly. Confirm any newly surfaced host in the diff is authorized in `scope.md` (`recon-scope-triage`) before active testing, and never commit `recon/` snapshots to public repos.

<!-- VULNIX-ADDED: Worked Vulnix confirmed finding example -->
<!-- VULNIX-ADDED: sub-agent mapping -->
## Sub-Agent Mapping
- **recon-agent:** Runs `cbh diff` between recon manifest snapshots to surface newly added subdomains/endpoints, tech-stack drift, status-code flips (`403` -> `200`), and newly flagged secrets in `REGRESSION.md`.
- **test-agent:** Not applicable — this skill performs discovery/enumeration only (actionable leads are handed off to targeted `hunt-*` skills).
- **verification-agent:** Not applicable for recon-only enumeration; if an immediately reportable exposure is surfaced (e.g., live secret, claimed takeover, or mTLS bypass), runs this skill's `## Verification (System One)` section and the `triage-validation` 7-Question Gate before confirmation.
- **report-agent:** Not applicable — confirmed findings flow to `report-writing` after `verification-agent` approval.

## Example Output

- **Type**: Auth-Gate Regression Lead Confirmed via Snapshot Diff (`403 -> 200`)
- **Endpoint/Target**: `GET /api/v1/reports/export`
- **Evidence**: `cbh diff target.example` flagged `/api/v1/reports/export` flipping from `403` to `200`. Unauthenticated follow-up via `hunt-auth-bypass` confirmed `200 OK` returned live CSV export records (soft-404 control returned `404`).
- **Severity**: High (CVSS 7.5) — Authorization regression exposing authenticated export endpoint.
- **Reproduction Steps**:
  1. Run `cbh diff target.example` and inspect `REGRESSION.md`.
  2. Verify `/api/v1/reports/export` against soft-404 control and confirm unauthenticated data read.

<!-- VULNIX-ADDED: Vulnix sub-agent phase mapping -->
