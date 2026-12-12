# Testing: how a plan and a measure earn their place

**HARDEN runs nothing.** It holds MITRE's text, a model's drafts, the records of each review, and a planner that orders
what a person is asked to do. Nothing here has been carried out on a real system, and no test below says a measure
works. Run everything with:

```sh
python3 -B -m unittest discover -t . -s tests
python3 -B -m attackharden check
```

The suite needs a git checkout for its hygiene tests (they list the tracked files); in an unpacked archive they are skipped.

## What each kind of testing shows

| What | How | What it shows | What it does not |
|---|---|---|---|
| The library | `check`, the hygiene and no-action tests | every file passes its caps, one-line, denied-term and no-command-shape checks; no address or home path; no module imports a network or process library | that a measure is right |
| The planner | scenarios, mutations, determinism, shuffles | the order of a plan meets H01 to H23 for the invented incidents | that a step does what its text says |
| The linter | one test per invariant I01 to I31, mutations | a plan that breaks an invariant is refused with the invariant it names | anything about the planner's choice among plans that pass |
| Fuzz with an independent oracle | `HARDEN_FUZZ=N`, `HARDEN_FUZZ_START=K` | for generated and hostile input: exit 0 or 3, no traceback, two runs and a shuffle equal, and an oracle written from the design alone agrees | input nobody thought of |
| Hostile text | `test_danger`, `test_hostile_text` | text from another document that looks like a trap is withheld, never obeyed, and never a reason to refuse the plan | that the danger screen is complete |
| The overlay | `test_context`, `test_monotonic` | with any pack of a seeded set the plan is at least as strict, and without a pack the bytes are unchanged | that a person's file is right |
| The front ends | `test_contract`, CLI and MCP tests | the documents and answers have the shapes of `docs/contract.md`; the MCP server is read-only | |

## Status of a measure and platform

`skeleton`, `external`, `rejected`, `drafted`, `reviewed`, `tested` (design section 8). A status is computed from records
(`data/records/<ID>.toml`, `[[review]]` rows added at the end) that name a hash; it is never typed. A review counts only
from a `person:` who is not the author; a model's review never counts; a later fail stands until a different person
passes it, and only where the caller has authenticated the record (none can be here, so nothing is `reviewed`). `tested`
cannot be reached yet: ASSESS exists, but nothing here reads its hand-back. With shipped content every measure is `skeleton`, but two are `external`.

## Scenarios

`attackharden/data/scenarios/<name>/` holds `clear-plan.json` and `expect.toml`, with invented data only (documentation
address ranges). For every scenario the plan meets `expect`, the linter is clean, the bytes repeat (a second run, three
shuffles, another hash seed, time zone, locale and working directory), and every mutation is refused with the invariant
it names. `python3 -m attackharden scenarios` lists them.

## The independent oracle and the fuzz

`tests/oracle.py` was written from `docs/design.md` alone and imports `datetime`, `json` and `re` only. The linter was written
apart from the planner. Where the fuzz found a disagreement it is written up in `docs/notes.md` (Fuzz findings) and has
a test. The linter's tests and the oracle's are not read by whoever writes the planner.

## What may be trusted when

The skeleton and the front ends; the order of a plan only after the linter, the planner and the fuzz have each passed an
adversarial review by someone who did not write them, and the full round of `docs/plan.md` task 21 ends with nothing
that changes a served plan; the content of a measure never before `reviewed`.
