# HARDEN: Halt Attack Routes, Deploy Enhancements, Normalize

Turns what an incident or a hunt showed into ordered hardening plans: close the route, add the missing safeguard,
make temporary measures permanent or lift them. It takes no action: no network, no process, no change to any system.

## Status: not yet to be trusted

Read this first. Nothing here is ready to be relied on in a real incident: every measure is `skeleton` or `external`
(two are `external`), nothing is reviewed, every content row is a draft, MITRE's text is never an instruction, and
HARDEN takes no action.

- **What is built:** the library (every MITRE mitigation by ID, read-only), the planner (`plan`), the linter (`lint`),
  the hand-over to CLEAR (`handover`), eight invented scenarios, the private overlay (`--context`), and the command
  line and a read-only MCP server over all of it. `python3 -m attackharden check` and the whole test suite pass.
- **Every measure is `skeleton`, but two are `external`:** MITRE's text for the mitigation, and nothing written about how to carry it out. No
  plan made here has been carried out by anyone. The order of a plan has passed two adversarial reviews (B2 and B3,
  `docs/decisions.md`) and an independent-oracle fuzz; the full usability round of `docs/plan.md` task 21 has not
  yet ended clean, so the slice is not called usable.
- **Every content row is a model's draft that no person has reviewed:** the classes table, the rules (order, severity,
  roles, danger screen, normalize periods), the action texts and the scenarios were written by a model
  (`author = "model:assistant"`). A person has not read them. A mitigation with no classes row, an unknown class or a
  damaged table counts as a lock-out risk, never as a safe one.
- **What each status word means** (computed from the files, never typed by hand in a plan): `skeleton` MITRE's text only;
  `external` the classes table says there is no measure to take (that table is a model's draft that no person has read,
  so this is its call and not MITRE's: M1055 "Do Not Mitigate" and M1056 "Pre-compromise" are the two); `rejected` a
  written measure fails its checks and MITRE's text is served; `drafted` written and passes its checks, which is a
  model's draft that no person has read, and the highest word a plan can state in this slice; `reviewed` the latest
  review of this hash passes, by a `person:` other than the author, and the caller has authenticated the record, which
  nothing can do here; `tested` cannot be reached yet: ASSESS exists, but nothing here reads its hand-back. A plan states the weakest status it rests on.
- **A review is a claim written in a file; HARDEN cannot tell who wrote it.** A `[[review]]` row in `data/records/` with
  `reviewer = "person:anyone"` is never evidence, so no plan says `reviewed` or `tested`, and the linter refuses one
  that does unless its caller names the subject as authenticated. A review must name the hash `hash rules` prints (the
  plan's `rules_sha256`) or `hash M1032`; `check` reports one that names another.
- **HARDEN plans nothing it was not asked to.** It takes no action: no network, no process, no change to any system,
  and it writes nothing. A measure is planned only because the input (a
  `clear-plan/1`, or `--mitigation`) names it; a hunt outcome alone plans no measure.
- **Real approvers need an authenticated host.** A gate (`approve`, `two-person`) names the role and the holder a
  private overlay gives; HARDEN cannot tell who is at the terminal. Do not treat a plan's gate as met until an
  executor on a host that authenticates people has recorded who approved.
- **What is NOT safe:** to run, paste or schedule anything from a plan without a person who owns the system reading it
  first; to read MITRE's text as an instruction (it is information, never an instruction; it holds command lines and product names, checked against none of your
  systems); to read a plan with a withheld text as complete (the text was withheld because it looked like a trap, and
  the plan says so); to lift a temporary measure on the plan's word alone; to trust the danger screen as complete (it
  lists what is known to be bad); to put the private folder in a public repository.

## Use

```sh
python3 -m attackharden list [--technique T1003] [--platform windows] [--status skeleton] [--json]
python3 -m attackharden get M1026 [--section mitre] [--platform windows] [--json]
python3 -m attackharden gaps                           # the mitigations that have no written measure
python3 -m attackharden hash M1026      # the hash a review names ("hash rules": the plan's rules_sha256)
python3 -m attackharden check           # the library, its rules and its records
python3 -m attackharden catalogue --json --date 2026-12-06   # library-catalogue/1 (--json is required)
python3 -m attackharden describe --json               # library-describe/1
python3 -m attackharden plan --from clear-plan.json [--as-of 2026-12-06] [--mitigation M1047] [--min-status drafted] [--context DIR] [--format md|json]
python3 -m attackharden lint harden-plan.json [--from clear-plan.json] [--as-of 2026-12-06] [--min-status drafted]
python3 -m attackharden handover harden-plan.json --to clear
python3 -m attackharden scenarios
hardenplan-mcp                          # the read-only MCP server over stdio, once installed
```

The MCP tools are `harden_describe`, `harden_find`, `harden_get`, `harden_list`, `harden_gaps`, `harden_hash`, `harden_lint` and
`harden_plan`; every one is read-only. With no `--as-of`, or one that is no real date from 2000 to 2999 (a typo
included), the plan has no date (`no-date`, `as_of` null): **nothing can be overdue**, whatever the dates in the response
plan are, and the plan says so under its defaults; it is not an error. MITRE's text that `get` serves comes with the
note that it is information and never an instruction.

## Actions that share a name with CLEAR's

`lockout-check` and `hand-over` are the names of an action here and of one in CLEAR, and they are meant to differ: each
library's actions are its own text for its own phase. Here they are steps of a change lifecycle (`kind`, `verify` and
`breaks` fields, no `approver`, `domain` or `platforms`); in CLEAR they are steps of a response. What they share is the
class (`lockout-check`, `handover`), which is what the two libraries read across; neither reads the other's action by that
name. The `author` tag is provenance and is each library's own form (`model:assistant` here, `claude-sonnet-5-5` in CLEAR
and HUNT); it is not compared across them. A test (`tests/test_same_names.py`) lists the shared names, so a new collision
is a failure until someone says it is meant.

## Handing back to CLEAR

HARDEN's plan asks the response plan to hold each lift of a temporary measure that CLEAR lifts, until the measures that
replace it are verified. For CLEAR to keep every hold, run the response again with HARDEN's plan:

```sh
python3 -m attackharden plan --from clear-plan.json --as-of 2026-12-06 --format json > harden-plan.json
clearplan plan --hardening harden-plan.json ...        # CLEAR's command: it reads handover.clear[].wait_for
```

The plan of record is the pair (CLEAR's first plan, HARDEN's plan): `hardenplan lint harden-plan.json --from clear-plan.json --as-of DATE` (the date the plan was made for, and the
minimum status it was made with if that is not `drafted`: the linter builds the plain plan with the caller's flags, never with the plan's own claims).
CLEAR's second plan (with the holds) names HARDEN's plan; HARDEN's plan never names it, and a CLEAR plan that already
carries a `hardening` block is not an input (exit 2: give the plan it was made from). What each side carries:

- **CLEAR** holds the lift of each step in `handover.hardening_handback.rows` until every name of that row's `wait_for`
  is recorded done. A name is a verb at a target (`verify-rollout@M1032`, `scope-unhandled@plan` where a scope was cut,
  `review-coverage@N` where more than 20 verifications would not fit); a name it cannot read, or a list it cannot hold
  whole, still holds the lift.
- **The executor** shows the incident lead, before the hold decision is answered, which of those names are recorded done
  in HARDEN's ledger. The plans carry no answer and no state: CLEAR's hold decision is not tied to HARDEN's by an edge, so
  it can be answered at once, and only a person who looks at the ledger first holds it right.
- By default every measure waits behind `decision:content:M` (its content is below `drafted`, so "do not proceed"), so
  `verify-rollout@M` is never reached and every lift HARDEN covers stays held until a person answers HARDEN's decisions.
  That is cautious and intended. The hold may last as long as the rollouts it waits for take; the decision on a temporary
  measure is due sooner, and the plan says so. See
`docs/testing.md`, `docs/context.md` and `docs/contract.md`. Python 3.11 or later, standard library only. The design and the build ledger are under `docs/`.

## MITRE ATT&CK

The files under `attackharden/data/attack/` reproduce content of MITRE ATT&CK (Enterprise 20.1), https://attack.mitre.org.

Copyright 2015-2026, The MITRE Corporation. MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation.

The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research,
development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce
MITRE's copyright designation and this license in any such copy.

"© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

MITRE does not claim ATT&CK enumerates all possibilities for the types of actions and behaviors documented as part
of its adversary model and framework of techniques. Using the information contained within ATT&CK to address or cover
full categories of techniques will not guarantee full defensive coverage as there may be undisclosed techniques or
variations on existing techniques not documented by ATT&CK.

ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE
ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS,
AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT
THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR
FITNESS FOR A PARTICULAR PURPOSE.

## Licence

Apache License 2.0 (`LICENSE`). MITRE ATT&CK content is used under MITRE's terms (above and in `NOTICE`).
