# HARDEN: Halt Attack Routes, Deploy Enhancements, Normalize

Turns what an incident or a hunt showed into ordered hardening plans: close the route, add the missing safeguard,
make temporary measures permanent or lift them. It takes no action: no network, no process, no change to any system.

## Status: not yet to be trusted

Read this first. Nothing here is ready to be relied on in a real incident: every measure is `skeleton`,
nothing is reviewed, every content row is a draft, MITRE's text is never an instruction, and HARDEN takes no action.

- **What is built:** the library (every MITRE mitigation by ID, read-only), the planner (`plan`), the linter (`lint`),
  the hand-over to CLEAR (`handover`), eight invented scenarios, the private overlay (`--context`), and the command
  line and a read-only MCP server over all of it. `python3 -m attackharden check` and the whole test suite pass.
- **Every measure is `skeleton`:** MITRE's text for the mitigation, and nothing written about how to carry it out. No
  plan made here has been carried out by anyone. The order of a plan has passed two adversarial reviews (B2 and B3,
  `docs/decisions.md`) and an independent-oracle fuzz; the full usability round of `docs/plan.md` task 21 has not
  yet ended clean, so the slice is not called usable.
- **Every content row is a model's draft that no person has reviewed:** the classes table, the rules (order, severity,
  roles, danger screen, normalize periods), the action texts and the scenarios were written by a model
  (`author = "model:assistant"`). A person has not read them. A mitigation with no classes row, an unknown class or a
  damaged table counts as a lock-out risk, never as a safe one.
- **What each status word means** (computed from records that name a hash, never typed): `skeleton` MITRE's text only;
  `external` MITRE says nothing is done on the defender's own systems; `rejected` a written measure fails its checks
  and MITRE's text is served; `drafted` written and passes its checks; `reviewed` the latest review of this hash passes,
  by a `person:` other than the author (a model's review never counts; a later fail stands until a different person
  passes it); `tested` cannot be reached before ASSESS exists. A plan states the weakest status it rests on.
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
python3 -m attackharden hash M1026      # the hash a record names
python3 -m attackharden check           # the library, its rules and its records
python3 -m attackharden catalogue --date 2026-12-06   # library-catalogue/1
python3 -m attackharden describe --json               # library-describe/1
python3 -m attackharden plan --from clear-plan.json [--as-of 2026-12-06] [--mitigation M1047] [--min-status drafted] [--context DIR] [--format md|json]
python3 -m attackharden lint harden-plan.json [--from clear-plan.json] [--context DIR]
python3 -m attackharden handover harden-plan.json --to clear
python3 -m attackharden scenarios
hardenplan-mcp                          # the read-only MCP server over stdio, once installed
```

The MCP tools are `harden_describe`, `harden_find`, `harden_get`, `harden_list`, `harden_gaps`, `harden_lint` and `harden_plan`; every
one is read-only. An `--as-of` that is no real date gives a plan with no date (`no-date`), never an error. See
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
