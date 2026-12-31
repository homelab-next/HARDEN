# HARDEN: Halt Attack Routes, Deploy Enhancements, Normalize

Turns what an incident or a hunt showed into ordered hardening plans: close the route, add the missing safeguard,
make temporary measures permanent or lift them. It takes no action: no network, no process, no change to any system.
(The one exception, run by hand: the drafting tool calls a model and writes drafts, `docs/usage.md`.)

Apache License 2.0. Python 3.11 or later and its standard library only. The package is `attackharden`; the command is
`hardenplan` once installed, or `python3 -m attackharden` from a clone.

Uses MITRE ATT&CK (Enterprise 20.1, https://attack.mitre.org), © The MITRE Corporation, under MITRE's terms of use: the full notice is in `NOTICE` and `docs/licences.md`.

## Status: not yet to be trusted

Version 0.1.0. Nothing here is ready to be relied on in a real incident. Every measure is `skeleton` (MITRE's text, and
nothing written about how to carry it out), except two that are `external`. Nothing is reviewed. Every content row (the
classes table, the rules, the action texts, the scenarios) is a model's draft that no person has read. MITRE's text is
never an instruction. HARDEN takes no action, and a gate in a plan is not met until an executor on an authenticated host
has recorded who approved.

Built: the library (all 44 MITRE mitigations by ID, read-only), the planner, the linter, the hand-over, eight invented
scenarios, the private overlay (`--context`) and a read-only MCP server. The full status, and what is not safe, is in
`docs/status.md`: read it before you use a plan.

## Try it

From a clone of this repository (nothing to install):

```sh
python3 -m attackharden check                                  # prints "clean"
python3 -m attackharden list --status skeleton                 # the mitigations, with their names
python3 -m attackharden get M1026 --section mitre              # MITRE's text, with the note that it is not an instruction
python3 -m attackharden gaps                                   # the mitigations that have no written measure
python3 -m attackharden plan --from attackharden/data/scenarios/phished-workstation/clear-plan.json --as-of 2026-12-06 --format md
python3 -m attackharden scenarios                              # each invented scenario: "ok" or what failed
```

A plan states the weakest status it rests on in its first line. Without `--as-of` the plan has no date and nothing can
be overdue; the plan says so.

## Commands

| command | what it does |
|---|---|
| `list`, `get`, `gaps`, `hash` | read the mitigations: by technique, platform or status; one mitigation's text; the ones with no measure; the hash a review names |
| `check` | check the library, its rules and its records |
| `plan` | an ordered hardening plan from a `clear-plan/1`, or from `--mitigation` |
| `lint` | check a hardening plan against the response plan it was made from |
| `handover` | the claims of a plan for CLEAR, HUNT or ASSESS |
| `scenarios` | run the invented scenarios |
| `catalogue`, `describe` | the `library-catalogue/1` snapshot and what HARDEN emits, for programs |
| `hardenplan-mcp` | a read-only MCP server (stdio), once installed |

## What it does not do

HARDEN opens no network, starts no process and changes no system, and it writes nothing (but for the drafting tool,
`attackharden.draft`, which nothing else imports). It plans a measure only
because its input (a `clear-plan/1`, or `--mitigation`) names it; a hunt outcome alone plans none. A review in a file is
a claim, not proof: HARDEN cannot tell who wrote it. Do not run, paste or schedule anything from a plan without a person
who owns the system reading it first.

## In the family

HARDEN reads a CLEAR response plan and hands lifts of temporary measures back to CLEAR. See `docs/handback.md` and
[the family page in HUB](https://github.com/homelab-next/HUB/blob/main/docs/family.md).

## Read more

- `docs/status.md`: what is built, what each status word means, and what is not safe.
- `docs/usage.md`: every command with its flags, and the MCP tools.
- `docs/handback.md`: the action names shared with CLEAR, and handing back to CLEAR.
- `docs/context.md`: bringing your own material, and the private folder.
- `docs/design.md`, `docs/plan.md`, `docs/decisions.md`, `docs/outline.md`, `docs/notes.md`: the design, the build plan and ledger, and the decisions.
- `docs/contract.md`: the library contract. `docs/testing.md`: how the content is tested.
- `docs/licences.md`: licences and the MITRE ATT&CK notice (Enterprise 20.1, https://attack.mitre.org). This repository is
  Apache License 2.0 (`LICENSE`, `NOTICE`).

Tests: `python3 -B -m unittest discover -t . -s tests` from the repository's folder.

Before a push: `tools/check` (the privacy scan, the copies, the suite).
Pre-push hook: `tools/install-prepush-hook.sh`.
