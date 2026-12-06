# HARDEN: Halt Attack Routes, Deploy Enhancements, Normalize — outline

Date: 2026-12-06. Private. An outline for the owner to review, not a design. Framework: NIST SP 800-61r3 (April 2025)
and the CSF 2.0 outcomes it profiles. Companion files: `gap-analysis.md`, `assess-outline.md`.

## 1. Purpose

HARDEN turns "how did they get in, and what is only held shut for now" into an ordered set of **hardening measures**,
each stated as a plan an executor carries out. Third of four: HUNT finds it, CLEAR removes it, **HARDEN closes the
route**, ASSESS checks the result. Like the others it **takes no action**: no network contact, no credentials, no
change to any system. CASE, another agent framework or a person executes, with a person passing every gate.

The three words, as jobs:

- **Halt Attack Routes**: close the specific path an incident or a hunt showed (the weakness each technique used),
  and the paths next to it (ID.RA-05.C1 "attack vectors, attack surfaces, and lateral paths").
- **Deploy Enhancements**: add safeguards and telemetry that were missing (a mitigation not in place; a data type
  HUNT's `gaps` says nobody collects).
- **Normalize**: bring temporary response measures to a permanent, owned state or lift them (800-61r3 RS.MI.N1: "an
  emergency workaround that must be removed within hours, a temporary workaround to be removed within two weeks, or
  a permanent solution"), and return configuration to a stated baseline.

## 2. What it owns in 800-61r3 / CSF 2.0

800-61r3 puts Protect in preparation (s2.1: "Govern, Identify, and Protect help organizations prevent some incidents,
prepare to handle incidents that do occur, reduce the impact of those incidents"), and Table 2 marks most PR rows
Medium with "N1: Lowering the number of incidents" (PR). HARDEN owns the *plan* side of these:

| CSF | 800-61r3 says | HARDEN's part |
|---|---|---|
| PR.AA-01..06 | identities, authentication, access permissions, physical access | measures keyed to ATT&CK mitigations for credential and access techniques (M1026, M1032, M1036 ...) |
| PR.DS-01/02/10 | data confidentiality and integrity | measures for exfiltration and data-impact techniques |
| PR.DS-11 (High) | "Backups can be particularly important for recovery purposes" | backup isolation, restore testing as a measure; the test itself is ASSESS |
| PR.PS-01..06 | configuration, software and hardware maintenance, **PR.PS-04** "Logs are particularly important", execution control | configuration and execution-control measures; **telemetry measures** from HUNT gaps (PR.PS-04) |
| PR.IR-01..04 | networks and environments protected, resilience | segmentation and path restriction measures (the "routes" in Halt Attack Routes) |
| ID.RA-05 (High) | C1 "threat modeling ... lateral paths through organizational assets" | route analysis: from a technique chain to the measures that cut it (later stage) |
| ID.RA-06 (High) | risk responses; R1 "criteria for making decisions regarding appropriate risk responses"; N2 accept, mitigate, transfer, avoid | HARDEN plans *mitigate* and *avoid*; *accept* is CASE's exceptions register, *transfer* is people |
| ID.IM-03 (High) | N2 improvements include "identifying TTPs that are not currently being blocked by safeguards or flagged by detection technologies" | input side: CLEAR handover and HUNT evasion gaps become HARDEN requirements |
| RS.MI (High) | N1 duration of containment measures | Normalize: each temporary measure from CLEAR's `handover.harden` is made permanent, replaced or lifted |

Not HARDEN's: PR.AT (people's training), GV.* (policy, contracts), DE.* (HUNT and the SIEM), the response itself
(CLEAR), testing whether a measure works (ASSESS).

## 3. The objects

### 3.1 The item: a hardening measure, pulled by ID

One item per **ATT&CK mitigation ID** (`M1032`), sections per platform, the same shape as a HUNT plan per technique.
The skeleton is generated from the pinned STIX file HUNT already uses (mitigations and the techniques each mitigates
are in it), so every ID exists from day one at status `skeleton`.

Sections (each `get M1032 --section S [--platform P]`):

| section | content |
|---|---|
| `summary` | what the measure achieves, one paragraph, vendor-neutral |
| `mitre` | MITRE's own text for the mitigation (as HUNT's `detection` is MITRE's) |
| `techniques` | the techniques it addresses, from STIX, each with *which part* of the technique it stops |
| `measure` | what is done, at the level an administrator needs, naming OS artefacts and settings classes, **no command lines** (same rule as CLEAR: commands live in private bindings and approved procedures) |
| `prereq` | what must be true first (inventory of affected assets, a maintenance window, a tested rollback) |
| `breaks` | what stops working, for whom; the usual business objection |
| `rollback` | how to undo, or `reversible = "no"` |
| `verify` | the observable that shows it is in place: **a reference to an ASSESS check id** |
| `residual` | what the measure does not stop (the evasion that still works) |
| `d3fend` | D3FEND technique ids, references only (licence to check) |
| `csf` | CSF 2.0 subcategory ids (PR.AA-05 ...) |
| `sources` | whose public material it drew on |

Catalogue item: `kind = "measure"`, `action_effect` `changes` (or `destructive` where a platform's measure removes
something), `reversible`, `status` per platform.

### 3.2 A second kind: a telemetry requirement

`kind = "telemetry"`, pulled by HUNT's gap-type id (`process-memory`, from `data/gaps/taxonomy.toml`): which evidence
to start collecting, the OCSF classes that would hold it (HUNT already names them), which techniques and HUNT steps
become visible, retention needed by HUNT's look-back. This is PR.PS-04 made concrete. `action_effect = "changes"`.

### 3.3 The composed document: `harden-plan/1`

Like CLEAR, HARDEN also **composes**: input is a CLEAR plan's `handover.harden[]` (mitigation ids, techniques, where,
the finding, and the temporary measures in force), HUNT `gaps --json`, and optionally a binding. Output, ordered:

1. **Normalize first**: every temporary measure from CLEAR, each with a decision (make permanent as measure X, replace
   with measure Y, lift) owned by a role, and a due date from the measure's stated duration (RS.MI.N1). A held block
   nobody owns is the most common hardening failure.
2. **Halt**: measures for the mitigations CLEAR named, on the entities and classes of asset involved.
3. **Deploy**: measures for neighbouring techniques (same tactic, same entry point) and telemetry requirements that
   would have shown this incident earlier.

Each step carries the CLEAR step fields (effect, reversible, approver role, breaks, rollback, verify-by ASSESS id) and
a gate computed from them. Ordering rules are few and in one data file (e.g. "telemetry before the change it would
show", "a measure that can lock out administrators gets a lock-out check first", borrowed from CLEAR R17).

### 3.4 Private parts

`bindings/<env>.toml`: for each measure, how this environment does it (GPO name, config management role, tool), who
approves, the asset groups, which measures are already in place (`state = "in-place" | "partial" | "absent" |
"excepted:<register entry>"`). Kept outside every repository, like HUNT's and CLEAR's.

## 4. Following the shared contract

Start from HUNT once it conforms (contract plan, "HARDEN and ASSESS"): copy `contract.py` (token `harden`),
`describe.py`, `mcp.py`, `tests/test_contract.py`. The first commit with any command has:

- `harden get M1032 --section measure --platform windows [--json]` -> `library-answer/1`; IDs exact, nearest on miss.
- `harden list [--technique T --platform P --status S --kind measure|telemetry] --json`.
- `harden catalogue --json [--date D]` -> `library-catalogue/1`, items `measure` and `telemetry`, honest
  `action_effect` and `reversible` (contract s8: "a HARDEN item changes systems").
- `harden describe --json` -> `library-describe/1`: status words with tiers, sections, kinds, gates.
- `harden plan --from clear-plan.json [--gaps hunt-gaps.json] [--binding B] --json` -> `harden-plan/1` (private).
- MCP `harden_describe`, `harden_get`, `harden_list`, `harden_find`, `harden_gaps` (measures with no content), `harden_plan`;
  read-only, no tool approves.
- Hand-off records it writes: `harden-plan/1` (JSON, code) and `harden-outcome/1` (TOML a person or executor fills:
  measure id, platform, scope, state reached, verify check id run, result, plan hash).
- Errors and exits per contract s10; privacy per s11 (no host or account in a public document; a plan is private).

## 5. What it takes from the other libraries

| From | What | Becomes |
|---|---|---|
| CLEAR `handover.harden[]` | mitigation ids, techniques that used the weakness, where, the finding, **temporary measures in force** | Halt steps and Normalize decisions |
| CLEAR responses `harden` field | mitigation ids per technique "each with the weakness it answers" (CLEAR design s3) | the `techniques` section's "which part it stops" |
| HUNT `gaps` | missing data types ranked, OCSF classes | telemetry items and Deploy steps |
| HUNT `evasion` / `blind` | how a step is avoided and what would still show it | `residual` and neighbouring measures |
| HUNT LOL lists | binaries an attacker lives off | execution-control measures (M1038, M1042) |
| CASE registers | exceptions (accepted risk) | a measure excepted is shown, not planned, with its expiry |
| Strat2Task | objectives and effects tagged `csf` / `attack` | a measure matched to a task: tasking points at it |

## 6. What it hands on

- **To ASSESS:** for each step, the check that shows it in place (`verify` id) and the claim to re-test later;
  each Normalize decision's due date as a sustainment check.
- **To HUNT:** techniques whose telemetry was just enabled: re-run the hunt to set a baseline.
- **To CASE:** taskings / action requests (CASE's AR report kind) per gated step; register entries for measures a
  person decides to except (accept) instead.
- **To Strat2Task:** `harden-outcome/1` as an executor outcome for the task that asked for it.

## 7. Scope boundaries

- Plans only. Never applies a setting, never holds credentials, never contacts a system.
- No command lines in public content; vendor-neutral words (HUNT's denied-term list).
- Not a benchmark: it does not reproduce CIS or STIG text (licences), it may reference their ids.
- Not risk acceptance: an exception is a person's decision recorded by CASE.
- No offensive content: `residual` says what still works in defender's terms, never how to do it.

## 8. Trust and review

Status per measure and platform, computed from hash-named records, as HUNT: `skeleton` (MITRE text only), `drafted`,
`reviewed` (a person not the author passed this hash), `tested` (in a lab: applied, the ASSESS check passed, the
named HUNT test case for each technique it claims to stop no longer succeeds or is now detected, nothing broke beyond
`breaks`, rollback worked). `tested` therefore depends on ASSESS existing. A plan states the weakest status it rests
on. Model drafting uses HUNT's check-and-retry loop and adversarial pass; a model's review never makes `reviewed`.

## 9. Risks

- **Lock-out and outage.** Hardening breaks things more often than response does. Every step with `breaks` names who;
  measures touching authentication or administrative paths get a lock-out check and two people (CLEAR R17).
- **False assurance.** "In place" is not "works". HARDEN never says a route is closed; ASSESS does, by test.
- **Licence.** D3FEND, CIS, STIG and vendor guides each have terms; reference ids only until checked.
- **Model-drafted settings.** Wrong setting names are the HUNT experience again; drafted is a lead, not advice.
- **Scope creep into config management.** HARDEN says what and why; the binding says how here; Ansible or GPO does it.

## 10. Staged build

| Stage | Contents | Shippable when |
|---|---|---|
| **H1 (first slice)** | skeleton of every M-id from pinned STIX (HUNT's `build.py`); `get`, `list`, `catalogue`, `describe`, `check`, MCP; contract test; `harden plan --from clear-plan.json` doing **Normalize + Halt** with skeleton content (MITRE text) | a CLEAR scenario's plan yields a harden plan listing every temporary measure with an owner decision |
| H2 | telemetry kind from HUNT gaps; Deploy steps; binding with `state` | `hunt gaps --json` round-trips into telemetry items |
| H3 | drafted content for the mitigations CLEAR's 20 response modules name; review records | 20 measures `drafted`, a few `reviewed` |
| H4 | `harden-outcome/1`; ASSESS check ids in `verify`; `tested` path | after ASSESS A2 |
| H5 | route analysis (ID.RA-05.C1): from technique chains to the minimal set of measures that cut them | after real use; needs design |

## 11. Owner decisions needed

1. Item key: ATT&CK mitigation ids (recommended: they exist for every technique and CLEAR already emits them) or
   D3FEND techniques, or both as kinds.
2. Does HARDEN compose plans (recommended, for Normalize) or only serve items in H1?
3. Licences: D3FEND reference ids; CIS/STIG ids only, no text.
4. Gate words: reuse CLEAR's (`none`, `approve`, `two-person`).
5. The Normalize default due dates (RS.MI.N1 gives hours / two weeks / permanent as examples).
6. Package and command names (`attackharden`, `harden`), private repository to start.
