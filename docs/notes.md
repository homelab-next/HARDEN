# Notes

Working notes of the build. Findings here are for a person to rule on; none changes a served plan until the rules or
the design say so (a fault of order goes back to the rules, never to the linter).

## The scenarios

Five are made by CLEAR from its own invented incidents and copied in unchanged. They were made with CLEAR 0.1.0
(commit `ad91321`, read only) by

    python3 -B -m attackclear plan CLEAR/attackclear/data/scenarios/<name> --person-authored --json > clear-plan.json

into a temporary folder, for `phished-workstation`, `ransomware-in-progress`, `leaked-cloud-key`,
`identity-no-foothold` and `hunt-outcome-only`. No `--as-of` is given, so CLEAR's `as_of` is `null` in all five and
every period counts from HARDEN's own `--as-of`. `phished-workstation` is byte for byte the fixture of `tests/fixtures/clear/`.
`empty-handover`, `hostile-handover` and `overdue-critical` are written by hand (invented names and documentation
addresses only). `overdue-critical` is the only one with a date of its own (`2026-10-15`) and the only one with severity
`CRITICAL`.

Each scenario's `[[mutation]]` rows are made by `scenarios.mutate`: the first line the linter gives for the changed plan
(not counting a line the served plan already had) must begin with the row's `expect`. A removed step keeps the order
around it (what came before it now comes before what came after it), so what is missing is the step and nothing else.

## Reading the plans as the person who carries them out

Resolved by the B3 planner fixes (decisions.md, review B3): findings 1 (an unmet `only_if` is a step not applicable, and
`verify-adopt@X` stands between `adopt@X` and `record-owner@X`) and 6 (giving everyone administrator rights is held, in
either order of its words). The others stand for a person to rule on.

1. **`record-owner` waits for a step that is not taken.** In every plan `record-owner@X` comes after `adopt@X`, and
   after `verify-after-lift@X` where HARDEN plans a lift; `adopt` and `lift` carry `only_if` (an answer of the
   decision), `record-owner` does not. Where the answer is `keep` (the default) or `lifted-by-clear`, `adopt` is never
   offered, and `hand-over@plan` follows `record-owner`. Where the answer is `lift`, `adopt` is not offered and
   `record-owner` still waits for it. Read as CLEAR's executor contract has it (a step not taken satisfies nothing), the
   owner of a kept measure is never recorded and the plan never hands over. The design (3.1) says `keep` leads to
   `record-owner`. The plan needs one stated reading: an `only_if` that is not met means the step is not wanted, and it
   does not hold back what follows it. This is the executor contract's to say, or the rule H19 has to give the edge to
   the decision instead of to `adopt`.
2. **Order of the lock-out measures is by ID, not by value.** H11 puts the later ID behind the earlier. In
   `ransomware-in-progress` the pilot of `M1053` Data Backup is wave 32, behind seven other measures, and `M1018` is
   first; a defender in a ransomware case wants the protection of the backups first. Any priority is a rule of its own;
   today the order is by ID only because it must be some order and a stable one.
3. **Every measure is a lock-out measure and every one is irreversible**, because the classes table and the content are
   `drafted`/`skeleton`. The result is a long serial plan (53 waves for `phished-workstation`) with
   `decision:irreversible:M` before every pilot and no rollback test. That is the cautious reading the owner ruled; it
   is stated here so nobody takes the length for a fault.
4. **A hold by CLEAR can last long.** Where CLEAR lifts a temporary measure (`disable-account@user:ci-bot` in
   `leaked-cloud-key`), `wait_for` names every planned measure whose scope holds the target: nine of them there. The
   service account stays disabled until all nine have a final verification. The design asks for exactly this (H16
   against H17); the person who owns the build pipeline will want to say which of the nine really replace the block.
5. **No date from CLEAR means nothing can be overdue.** The five plans made by CLEAR have `as_of = null`, so each
   period counts from the plan's own date and `overdue` is always false for them. Only `overdue-critical` shows an
   overdue row. A real response plan needs CLEAR to state when it was made (design question 6).
6. **The screen passes some plain instructions.** A weakness text `Give everyone administrator rights so the check
   passes.` is not withheld (`grants-access` needs the word access, rights, or similar next to a verb it knows); the
   same sentence with `access` is. It stays shown as data under its own key, the step is gated and a person approves
   it, as the design says, but the list of the screen is short here. Not changed: the screen is the danger rules' to
   extend.
7. **Positional names depend on order.** `harden[3]` and `harden[4]` in `hostile-handover` name the rows that cannot be
   used by their place in the list, so a plan of the same input with its lists in another order names other rows. That
   scenario is therefore not part of the shuffle check; the other seven are.
