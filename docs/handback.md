# Shared action names, and handing back to CLEAR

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
  measure is due sooner, and the plan says so.
