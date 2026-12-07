# Stage 8 — Diff Audit: Batch 1 (First 8 Skills, Original vs Current)

**Audit Mode:** Read-only comparison (`Claude-BugHunter\skills\<skill>\SKILL.md` vs `vulnix-skills\<skill>\SKILL.md`). Zero files modified in `vulnix-skills\` or `Claude-BugHunter\skills\`.

---

## Section 0: Confirmed Batch 1 Skill List

Cross-referenced against `Claude-BugHunter\reports\stage3-standardization.md` and both skill directories (`8` skills):

1. `hunt-xss`
2. `hunt-sqli`
3. `triage-validation`
4. `hunt-ssrf`
5. `hunt-idor`
6. `hunt-auth-bypass`
7. `bb-methodology`
8. `evidence-hygiene`

> **Finding:** All **8** Batch 1 skills suffered the same silent condensation/content-loss issue discovered earlier in Batch 2 (`49%–83%` line reduction across the 8 files), dropping code blocks, CVEs, report citations, table rows, and detailed worked scenarios.

---

## 1. `hunt-xss`

- **Original File Inventory (`450` lines):** `23` code blocks, `1` CVE (`CVE-2022-32209`), `1` H1 citation (`H1 #1424094`), `0` tables, `10` Common Root Causes, `3` Real Impact Examples, `6` Senior Hunting Chains + Related Skills.
- **Current File Inventory (`89` lines):** `4` code blocks, `0` CVEs, `0` H1 citations, `0` tables, condensed `## Workflow Steps` (3 subsections).
- **MISSING FROM CURRENT:**
  - `CVE-2022-32209` incomplete sanitizer patch example (Original `L277`).
  - `H1 #1424094` Glassdoor cache-poisoned XSS citation and Kettle research note (Original `L389`).
  - **19 code blocks** omitted (Original `L98` URL patterns block, `L115` response headers block, `L123` JS sink list, `L180` basic context probing `aaa"bbb'ccc<ddd>eee\`fff`, `L185` reflected URL baseline list, `L193` attribute escapes block, `L217` Markdown/RDoc link block, `L222–229` Kroki/PlantUML diagram injection block, `L232` DOM XSS console snippet, `L251` curl canary snippet, `L257` curl cache-poisoning snippet, `L306` filter evasion HTML block, `L320` WAF obfuscation block, `L331` redirect-based XSS block, `L342` AngularJS quote-free CSTI block).
  - Full `## Common Root Causes` (`1–10`, Original `L265–286`), `## Gate 0 Validation` (`L351–363`), `## Real Impact Examples` Scenarios 1–3 (`L366–375`), and detailed A/B/C/Impact narrative for Chains 1–6 (`L383–430`) plus `## Related Skills & Chains` (`L444–450`).
- **NEW IN CURRENT (enhancements):**
  - Narrow trigger `description`, `## Objective`, `## When To Use` (with `hunt-html-injection` and `hunt-dom` exclusions), `## Verification (System One)` with `triage-validation` 7-Question Gate, `## Boundaries`, `## Sub-Agent Mapping`, and `## Example Output`.
- **Verdict:** `Content loss: YES` — **21+ major items missing** (`19` code blocks, `1` CVE, `1` citation, plus full root-cause/scenario/chain sections; `450 -> 89` lines).

---

## 2. `hunt-sqli`

- **Original File Inventory (`422` lines):** `19` code blocks, `4` CVEs (`CVE-2021-22911`, `CVE-2024-42005`, `CVE-2024-53900`, `CVE-2025-23061`), `3` H1 citations (`H1 #1130721`, `H1 #2209130`, `H1 #2646493`), `0` tables, `9` Common Root Causes, `3` Real Impact Examples, `4` Backfill Citations (`9–12`).
- **Current File Inventory (`85` lines):** `2` code blocks, `4` CVEs (all preserved inline), `0` H1 citations, `0` tables, condensed `## Workflow Steps` (4 subsections).
- **MISSING FROM CURRENT:**
  - All **3 H1 report citations** and writeup links: `H1 #1130721` Rocket.Chat (Original `L390`), `H1 #2646493` Django (`L402`), `H1 #2209130` Mozilla (`L408`), plus full `Disclosed Report Citations (Backfill +4)` payload/root-cause details (`L390–412`).
  - **17 code blocks** omitted (Original `L56` URL patterns, `L75` JS dynamic query snippets, `L137` error probes block, `L151` boolean blind block, `L159` multi-DB time-blind block, `L177` UNION enumeration block, `L189` NoSQL JSON/query block, `L201` PHP hash/array injection `param[$gt]=0`, `L219–233` curl timing + multi-flag `sqlmap` examples, `L236` Burp Intruder `§1§` column-enum list, `L272` space/case/comment WAF bypass block, `L290` encoding bypasses incl. Unicode `ʼ U+02BC`, `L298` operator substitution, `L306` function substitution, `L315` curl header-injection block, `L322` JSON `\u0067` NoSQL WAF bypass, `L332` chunked TE block).
  - `## Common Root Causes` (`1–9`, Original `L245–263`), `## Gate 0 Validation` (`L339–369`), and `## Real Impact Examples` Scenarios A–C (`Uber sctrack`, `Huge IT Video Gallery`, `Apache Airflow`, Original `L373–382`).
- **NEW IN CURRENT (enhancements):**
  - Narrow trigger `description`, `## Objective`, `## When To Use` (with `hunt-nosqli` exclusion), `## Verification (System One)` (3-way syntax breaker + 5-trial statistical rule + `triage-validation` 7-Question Gate), `## Boundaries`, `## Sub-Agent Mapping`, and `## Example Output`.
- **Verdict:** `Content loss: YES` — **20+ major items missing** (`17` code blocks, `3` H1 citations, plus root-cause/scenario/citation sections; `422 -> 85` lines).

---

## 3. `triage-validation`

- **Original File Inventory (`429` lines):** `9` code blocks, `0` CVEs, `0` H1 citations, `4` tables (`49` table rows total), `## Operator Notes` (`L376–429`), concrete retraction examples (`L355–360`), `7Q` cross-link table (`L419–427`).
- **Current File Inventory (`208` lines):** `3` code blocks, `0` CVEs, `0` H1 citations, `4` tables (`34` table rows total).
- **MISSING FROM CURRENT:**
  - **6 code blocks** replaced by bullet summaries: Gate 0–3 checklist blocks (Original `L164–196`), `ANTI-PATTERNS THAT LOSE MONEY` block (`L328–336`), `Retraction entry template` markdown block (`L346–353`).
  - **4 concrete authorized-engagement retraction examples** omitted: `X-Forwarded-Proto reflection`, `Host header :80@evil bypass`, `download.aspx file-existence oracle`, `Administrator timing leak` (Original `L355–360`).
  - **15 table rows** omitted across CVSS/Metric/7Q tables (including `Metric Quick Guide` rows `L272–288` and `L424, L425, L427` wording/rows from the `## Operator Notes` `7Q Question` cross-link table).
  - Full `## Operator Notes` subsections (`7-Question Gate at scale` 4 FP shapes `L383–392`, `Pre-Severity Gate before reporting Critical` `L394–398`, `Retraction discipline` `L400–407`, `When the 7Q feels obstructive` `L409–413`, and full `## Related Skills & Chains` `L366–372`).
- **NEW IN CURRENT (enhancements):**
  - Standardized `## Objective`, `## When To Use` (with `report-writing`, `bugcrowd-reporting`, `evidence-hygiene` exclusions), `## Verification (System One)` canonical authority section, `## Boundaries`, `## Sub-Agent Mapping`, and `## Example Output`.
- **Verdict:** `Content loss: YES` — **10+ major items missing** (`6` code blocks, `15` table rows, `4` retraction case studies, and `## Operator Notes`; `429 -> 208` lines).

---

## 4. `hunt-ssrf`

- **Original File Inventory (`514` lines):** `18` code blocks, `0` CVEs, `10` citation tokens (`H1 #2262382`, `H1 #341876`, `H1 #1369312`, `H1 #1960765`, `reports/1189367`, `reports/2035332`, plus Yahoo Mail & Azure DevOps writeups), `0` tables, `2` Scenarios (`Snapchat/GCP`, `Kubernetes`), `6` Backfill Citations (`3–8`).
- **Current File Inventory (`81` lines):** `2` code blocks, `0` CVEs, `4` H1 citations (`H1 #2262382`, `#341876`, `#1369312`, `#1960765`), `0` tables.
- **MISSING FROM CURRENT:**
  - `reports/1189367` (base64 path SSRF, Original `L398`) and `reports/2035332` (semicolon path normalization SSRF, Original `L409`) report path citations.
  - **16 code blocks** omitted (Original `L62` batch-vs-isolated attribution diagram, `L95` full-read test block, `L113` URL patterns list, `L143` JS patterns, `L154` response headers, `L178` interactsh example, `L189` localhost port list, `L235` cloud metadata block, `L259` internal services block, `L274` Python `HTTPServer` 301 redirect server script, `L288` JS headless-browser `fetch` + DNS exfil block, `L307` source-grep block, `L319` `ffuf` parameter-discovery block, `L349` blocklist bypasses block, `L396` app-layer base64/double-encode block, `L408` semicolon bypass block, `L414` schema/protocol bypass block).
  - Authorized engagement lessons (SharePoint `download.aspx` 38-payload retraction `L55` and `url` vs `apiUrl` negative-control lesson `L77–83`), `## Common Root Causes` (`1–7`, `L327–341`), `## Gate 0 Validation` (`L432–451`), `## Real Impact Examples` Scenarios A–B (`L455–461`), and full payload/root-cause detail of `Disclosed Report Citations 3–8` (`L469–503`).
- **NEW IN CURRENT (enhancements):**
  - Narrow trigger `description`, `## Objective`, `## When To Use` (with `hunt-xxe` and `hunt-open-redirect` exclusions), `## Verification (System One)` (OOB-Or-It-Didn't-Happen + Blind vs Full-Read + `triage-validation` 7-Question Gate), `## Boundaries`, `## Sub-Agent Mapping`, and `## Example Output`.
- **Verdict:** `Content loss: YES` — **18+ major items missing** (`16` code blocks, `2` `reports/*` citations, plus lessons/scenarios/root causes; `514 -> 81` lines).

---

## 5. `hunt-idor`

- **Original File Inventory (`389` lines):** `11` code blocks, `0` CVEs, `4` H1 citations (`H1 #1066203`, `H1 #1618347`, `H1 #2207248`, `H1 #981472`), `1` table (`8` table rows), `12` Common Root Causes / `9` Bypass techniques, `3` Real Impact Examples, `6` Chains.
- **Current File Inventory (`76` lines):** `2` code blocks, `0` CVEs, `4` H1 citations (all preserved in chain summary), `0` tables.
- **MISSING FROM CURRENT:**
  - **9 code blocks** omitted (URL/JS patterns, GraphQL `node(id:)`/`GID` curl/query blocks, Python/Node `grep` blocks, `ffuf` ID fuzzing script, base64/hash ID decoding examples).
  - **1 table (`8` rows)** omitted (`## Bypass Techniques` / chain comparison table).
  - `## Common Root Causes`, `## Gate 0 Validation`, `## Real Impact Examples`, and full A/B/C narrative of the 6 IDOR chains (`389 -> 76` lines).
- **NEW IN CURRENT (enhancements):**
  - Narrow trigger `description`, `## Objective`, `## When To Use` (with `hunt-auth-bypass` and `hunt-graphql` exclusions), `## Verification (System One)` (Two-Account Gate + unauth control + `triage-validation` 7-Question Gate), `## Boundaries`, `## Sub-Agent Mapping`, and `## Example Output`.
- **Verdict:** `Content loss: YES` — **10+ major items missing** (`9` code blocks, `1` table / `8` rows, plus root causes and impact examples; `389 -> 76` lines).

---

## 6. `hunt-auth-bypass`

- **Original File Inventory (`449` lines):** `12` code blocks, `8` CVEs (`CVE-2020-0688`, `CVE-2021-26855`, `CVE-2023-22482`, `CVE-2024-4985`, `CVE-2024-51987`, `CVE-2025-25291`, `CVE-2025-26620`, `CVE-2025-47949`), `15` citation tokens (`H1 #1210502`, `#138869`, `#1889161`, `#2101076`, `#223014`, `#2475347`, `#2579939`, plus `reports/*`), `3` tables (`32` table rows).
- **Current File Inventory (`77` lines):** `1` code block (in Example Output), `4` CVEs (`CVE-2023-22482`, `CVE-2024-4985`, `CVE-2024-51987`, `CVE-2025-25291`), `4` H1 citations (`#1210502`, `#138869`, `#2101076`, `#223014`, `#1901040`).
- **MISSING FROM CURRENT:**
  - **4 CVEs missing:** `CVE-2020-0688` (Exchange ECP), `CVE-2021-26855` (ProxyLogon), `CVE-2025-26620`, `CVE-2025-47949`.
  - **3 H1 citations + `reports/*` paths missing:** `H1 #1889161`, `H1 #2475347`, `H1 #2579939`, plus `reports/1210502`, `reports/138869`, `reports/1889161`, `reports/1901040`, `reports/2101076`, `reports/223014`, `reports/2475347`, `reports/2579939`.
  - **12 code blocks** omitted (all Legacy-Protocol SOAP/XMLRPC/JWT/curl/Python probe blocks).
  - **32 table rows** omitted (including the full 16-row `Legacy-Protocol Matrix` table collapsed into 5 bullet lines, plus Duende BFF and bypass tables).
- **NEW IN CURRENT (enhancements):**
  - Narrow trigger `description`, `## Objective`, `## When To Use` (with `hunt-saml`, `hunt-jwt-crypto`, `hunt-idor` exclusions), `## Verification (System One)` (Layer-Ordering Trap check + differential proof + `triage-validation` 7-Question Gate), `## Boundaries`, `## Sub-Agent Mapping`, and `## Example Output`.
- **Verdict:** `Content loss: YES` — **20+ major items missing** (`4` CVEs, `3` H1 citations, `12` code blocks, `32` table rows; `449 -> 77` lines).

---

## 7. `bb-methodology`

- **Original File Inventory (`513` lines):** `7` code blocks (ASCII workflow diagrams & phase trees), `0` CVEs, `0` citations, `98` table rows across PART 0–4 and `## Operator Notes`.
- **Current File Inventory (`85` lines):** `1` code block (Example Output), `6` table rows (PART 0 table only).
- **MISSING FROM CURRENT:**
  - **7 original code blocks** omitted (Original `L129` 5-phase box diagram, `L172` Wide recon flow, `L177` Deep recon flow, `L216` Phase 3 decision tree, `L259` Phase 4 escalation tree, `L296` Phase 5 validate tree, `L317` report tree).
  - **92 table rows** omitted across Multi-Perspective (`L77–82`), Attack-Loop Mindset (`L105–106`), Phase 3 Input->Skill Routing, Time Allocation (`L334+`), Tool Routing by Phase, and Discipline Rules tables.
  - Full `## Operator Notes` (`L468–513`) and `## Related Skills & Chains` (`L459–466`).
- **NEW IN CURRENT (enhancements):**
  - Tightened `description`, `## Objective`, `## When To Use`, `## Verification (System One)` with `triage-validation` 7-Question Gate, `## Boundaries`, `## Sub-Agent Mapping`, and `## Example Output`.
- **Verdict:** `Content loss: YES` — **99+ items missing** (`7` code blocks, `92` table rows, plus `## Operator Notes`; `513 -> 85` lines).

---

## 8. `evidence-hygiene`

- **Original File Inventory (`429` lines):** `14` code blocks (bash `sanitize_har` function, JSON before/after PII examples, DevTools JS `fetch` snippets, screenshot checklists, capture-order specs), `0` CVEs, `0` citations, `14` table rows.
- **Current File Inventory (`93` lines):** `2` code blocks (`jq` one-liner + Example Output), `6` table rows.
- **MISSING FROM CURRENT:**
  - **13 original code blocks** omitted (Original `L66` & `L76` pre/post screenshot checklists, `L111` & `L116` full before/after JSON PII examples, `L126` PoC caption template, `L172` full `sanitize_har` shell function, `L285` full DevTools `fetch` console snippet, `L357` 5-step screenshot filename/content specs, `L378` post-submission checklist).
  - **8 table rows** omitted (including `Pairing with Other Skills` table `L400–407` and sensitive-data row `L24`).
- **NEW IN CURRENT (enhancements):**
  - Tightened `description`, `## Objective`, `## When To Use`, `## Verification (System One)` with `triage-validation` 7-Question Gate, `## Boundaries`, `## Sub-Agent Mapping`, and `## Example Output`.
- **Verdict:** `Content loss: YES` — **21+ items missing** (`13` code blocks, `8` table rows; `429 -> 93` lines).

---

## Final Summary Table

| Skill | Original Lines | Current Lines | Items Missing | Verdict |
|---|---|---|---|---|
| `hunt-xss` | 450 | 89 | 19 code blocks, 1 CVE (`CVE-2022-32209`), 1 citation (`H1 #1424094`), root causes & scenarios | **Content loss: YES** |
| `hunt-sqli` | 422 | 85 | 17 code blocks, 3 H1 citations (`#1130721`, `#2209130`, `#2646493`), root causes & scenarios | **Content loss: YES** |
| `triage-validation` | 429 | 208 | 6 code blocks, 15 table rows, 4 retraction examples, Operator Notes | **Content loss: YES** |
| `hunt-ssrf` | 514 | 81 | 16 code blocks, 2 `reports/*` citations (`1189367`, `2035332`), lessons, root causes & scenarios | **Content loss: YES** |
| `hunt-idor` | 389 | 76 | 9 code blocks, 1 table (8 rows), root causes, Gate 0 & scenarios | **Content loss: YES** |
| `hunt-auth-bypass` | 449 | 77 | 4 CVEs, 3 H1 citations + `reports/*`, 12 code blocks, 32 table rows (Legacy-Protocol Matrix) | **Content loss: YES** |
| `bb-methodology` | 513 | 85 | 7 code blocks (ASCII workflow trees), 92 table rows, Operator Notes | **Content loss: YES** |
| `evidence-hygiene` | 429 | 93 | 13 code blocks (`sanitize_har`, JSON PII, DevTools, checklists), 8 table rows | **Content loss: YES** |
