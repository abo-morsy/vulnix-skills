# Contributing to Vulnix Skills

All skills in `vulnix-skills` must follow the standardized 8-section structure and enforce Vulnix's anti-false-positive guarantee.

## Required `SKILL.md` Structure

1. **YAML Frontmatter:**
   ```yaml
   ---
   name: skill-name
   description: >
     Specific, narrow trigger condition describing when to load this skill and when NOT to use it.
   ---
   ```
2. `# <Skill Title>`
3. `## Objective`
4. `## When To Use` (include `Do NOT use when...` routing to sibling skills)
5. `## Workflow Steps` (concrete commands, payloads, detection patterns, and edge cases)
6. `## Verification (System One)` — must define class-specific proof criteria AND include:
   > `No finding from this skill is reported as confirmed until it also passes the triage-validation 7-Question Gate.`
7. `## Boundaries` — `scope.md` authorization, rate limits, and non-destructive proof rules
8. `## Sub-Agent Mapping` — explicit assignments for `recon-agent`, `test-agent`, `verification-agent`, and `report-agent`
9. `## Example Output` — a realistic confirmed finding with concrete evidence and reproduction steps

## Quality Checklist

- No generic filler or copy-pasted boilerplate across unrelated vulnerability classes.
- No verification bypass paths (never instruct reporting a lead without running `## Verification (System One)` + `triage-validation`).
- Engagement-neutral terminology (`scope.md`, `prior engagement findings`) rather than assuming a specific bug-bounty platform.
