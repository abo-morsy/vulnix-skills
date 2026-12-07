---
name: bb-methodology
description: "Use at the START of any hunting session to confirm engagement mode (PART 0: bug-bounty vs. red-team vs. WAPT), select Wide vs. Deep recon/testing routing across the 5-phase non-linear workflow, or apply the 4 false-positive discipline rules when stuck or switching targets."
sources: community, public_research
---

# Bug Bounty Methodology: Workflow + Mindset

## Objective
Provide the master 5-phase non-linear hunting workflow, engagement-mode gate (PART 0), critical thinking framework, tool routing, and false-positive prevention discipline for Vulnix engagements.

## When To Use
- **Use when:**
  - Starting a new engagement (mandatory PART 0 mode confirmation before Phase 0).
  - Deciding between Wide (recon sweep) vs. Deep (focused testing), rotating after 20/45-minute stalls, or running the Pushback Protocol.
  - Applying core false-positive discipline (Marker Discipline, Body-Diff Rule, Statistical-Sample Rule, Shell-Loop Ban).
- **Do NOT use when:**
  - You already know the target vulnerability class and need class-specific payloads (load the specific `hunt-*` skill instead).
  - Performing final finding confirmation/rejection (delegate to `triage-validation`) or PoC redaction (delegate to `evidence-hygiene`).

## Workflow Steps

### PART 0: Mode Confirmation (Hard Rule Before Phase 0)
| Engagement Type | What Counts as a Finding | What Gets Rejected |
|---|---|---|
| **Bug bounty** (H1/Bugcrowd/Intigriti/VDP) | Impact-demonstrated bugs ONLY | Hygiene alone (EoL software, permissive CSP, stack traces, info disclosure without impact) |
| **Red team** | Hygiene + recon + IoCs + defensive observations | Nothing — negative coverage is reportable |
| **Pentest (WAPT)** | Per signed SoW | Out-of-scope assets, unsigned testing |
| **Internal audit** | Compliance-mapped findings (PCI/ISO/NIST/GDPR) | Findings without control mapping |

If language is mixed, default to **bug-bounty discipline** (strictest validation).

### PART 1: Mindset & Daily Discipline
- **Define -> Select -> Execute:** Target `[feature/domain]` for `[C / I / A / ATO / RCE]`, pick 1–2 vuln classes, focus without wandering.
- **4 Thinking Domains:** Critical Thinking (trust boundaries, developer psychology, What-Ifs), Multi-Perspective (horizontal, vertical, data flow, time/state, mobile UA, business impact), Tactical Thinking (naming/error/env/version diffs, supply chain, webhooks), Strategic Thinking (asymmetry, intuition log, unknown management).
- **Anti-Patterns:** Avoid program hopping, tool-only hunting, >45 min rabbit holes, or aimless browsing.

### PART 2: The 5-Phase Non-Linear Workflow
1. **Phase 0 (Session Start):** Confirm mode, Wide vs. Deep route (`*.target.com` -> Wide; main webapp >3d -> Deep).
2. **Phase 1 (Recon):** Subdomain -> DNS -> HTTP -> Port -> Tech (`subfinder -> amass -> puredns -> httpx`; `gau/waymore -> katana -> uro`; `jsluice -> mantra -> trufflehog --only-verified`). Apply 5-minute rule per dead host.
3. **Phase 2 (Mapping & Analysis):** Map endpoints, auth model, business flows, JS files, roles, and anomalies.
4. **Phase 3 (Discovery):** Route inputs to `hunt-idor`, `hunt-sqli`/`hunt-nosqli`, `hunt-ssrf`, `hunt-xss`, `hunt-file-upload`, `hunt-business-logic`/`hunt-race-condition`, `hunt-auth-bypass`, `hunt-api-misconfig`, `hunt-ssti`. Try Error -> Time -> OOB -> Boolean. Rotate every 20 min if stalled.
5. **Phase 4 (Prove & Escalate):** Chain low-impact primitives into ATO, RCE, or financial/PII impact (minimize clicks/preconditions).
6. **Phase 5 (Validate & Report):** Run `/validate` (`triage-validation` 7-Question Gate), enforce **Multi-Tool Reproduction Bar** (2 independent HTTP stacks e.g. `curl` + Python `requests`/Burp for Critical/High), redact via `evidence-hygiene`, then format via `report-writing` / `bugcrowd-reporting`.

### PART 3: Navigation, Time Allocation & Pushback Protocol
- **Time Allocation:** SaaS BB (10% Recon / 70% Hunt / 20% Validate+Report); External Red-Team (40/30/30); WAPT (0/60/40); On-prem (5/50/45).
- **Pushback Protocol:** If user says "find more," assume you stopped early: load and walk 3 new `hunt-*` skill checklists matching observed surface and document negatives before pushing back.
- **Break the sequence for Criticals:** If a Critical surfaces early, validate and report it immediately before resuming recon.

### PART 4: Methodology Discipline (False-Positive Prevention)
1. **Marker Discipline:** 8+ char random alphanumeric canaries (`cpmark987abc`, `x4hd2k9pq`), never `test`/`evil`/`javascript`; check baseline response first; sub-tag OOB Collaborator payloads.
2. **Body-Diff Rule:** Bypass requires response **body** differential, not status code alone (`200 OK` with identical body != bypass).
3. **Statistical-Sample Rule:** Timing claims require **n >= 10 interleaved trials per group** (control + test) with test mean **>= 2σ** above control.
4. **Shell-Loop Ban (>5 iterations):** Use Python with per-iteration try/except instead of shell `for` loops to avoid silent array-expansion skips.

## Verification (System One)
1. Every candidate discovered during Phases 1–4 MUST satisfy the relevant discipline rules (Marker Discipline, Body-Diff Rule, Statistical-Sample Rule, Multi-Tool Reproduction Bar for High/Critical).
2. **No finding from this skill is reported as confirmed until it also passes the `triage-validation` 7-Question Gate.**

## Boundaries
- **Authorized scope only:** Confirm PART 0 engagement mode and written scope before running any active tool or probe.
- **Non-destructive discipline:** Coverage discipline and finding correctness are orthogonal; never use destructive payloads to compensate for missing proof.

<!-- VULNIX-ADDED: sub-agent mapping -->
## Sub-Agent Mapping
**Ownership:** Orchestration — consulted by all sub-agents at phase transitions, not owned by a single agent. Defines the 5-phase non-linear workflow, developer-psychology heuristics, and Wide-vs-Deep route selection.

- **recon-agent:** Consulted at session start to select Wide vs Deep recon routing and Phase 1 tool selection.
- **test-agent:** Consulted when transitioning from recon into Phase 3 hypothesis-driven testing and when pivoting targets.
- **verification-agent:** Consulted during Phase 4 to align candidate triage with engagement mode.
- **report-agent:** Consulted during Phase 5 to align deliverable tone with engagement type.

## Example Output
```markdown
## Session Routing & Confirmed Finding Summary
- **Type:** Engagement Mode & Phase 5 Hand-Off (Bug Bounty)
- **Endpoint/Target:** `https://app.target.local/api/v1/auth`
- **Evidence:** Phase 0 locked `Bug Bounty` mode. Legacy endpoint surfaced in Phase 2, tested with Python (>5 probes) and reproduced across `curl` + Python `requests` (Body-Diff confirmed), then cleared `triage-validation` 7Q Gate and `evidence-hygiene` redaction.
- **Severity:** High (per `triage-validation` Pre-Severity Gate)
- **Reproduction steps:**
  1. Confirm scope and PART 0 mode.
  2. Execute targeted `hunt-*` checklist and multi-tool reproduction.
  3. Pass `triage-validation` 7Q Gate before drafting final report.
```
