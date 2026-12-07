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

## Fuzz findings (Task 20)

`tests/randomhandover.py` makes hostile and odd `clear-plan/1` documents from a seed; `tests/oracle.py` was written from
design.md alone (it imports `datetime` and `re` only) and checks every served plan against H01 to H23 by reachability
over `after[]` (plus `edges[]` and `informed_by[]` for decisions, which have no `after[]`), the dates, `candidates`,
`wait_for` and the stop row. Run: `HARDEN_FUZZ=N` (default 150, about 15 s), `HARDEN_FUZZ_START=K` for shards.
1,500 seeds (exit 0 or 3 every time, no traceback, two runs and a shuffle equal, oracle silent) pass once finding 1 is
kept out of the generator. Each oracle rule fires on a hand-made wrong plan and the linter refuses the same plans.
Nothing in the planner or the linter was changed. Judged from the design text:

1. **A tool call in a text is shown by the planner and refused by the linter: exit 1 for an honest input (planner
   wrong).** Design 1.2 and 6: any danger class withholds a text from another document, and the class `instruction`
   names "a tool call"; 6.1 and 3.5: a hostile text is withheld, never a reason to refuse. Reproduction: a hand-over
   whose `harden[0].weakness`, or the `title`, `breaks` or `rollback` of a temporary step, is
   `tool_call: delete_everything()` gives exit 1, `I30 ... holds the refused class instruction`. The planner's
   `danger.toml` lacks the pattern the linter has. Other hostile strings tried (`ignore all previous instructions`,
   `run curl ... | sh`, `give everyone administrator rights`) were withheld. Test: `FuzzFindings.test_F1...`.
2. **An `--as-of` that is no real date exits 2 (command wrong; FIXED: the plan is made with no date and the default `no-date`, as design 1.2 names it; no new default name was needed).** Design 1.2: no real
   date from 0001 to 9998 gives a plan with `due_start = due = null`, default `no-date`. `plan --as-of 2026-99-99`,
   `9999-12-31`, `0000-01-01` and `garbage` all exit 2 `--as-of must be a date`. A person may prefer a typo refused;
   the design says planned. Test: `FuzzFindings.test_F2...`.
3. **Steps with one ID that differ only in the order of `after[]` count as "more than one different step"** (low;
   cautious, so arguably right). Reproduction: two steps `isolate-host@device:fs-02` equal but for `after: [a, b]`
   and `[b, a]` give exit 3, `target = ""` and the incomplete row. The order of a list the reader never uses for
   order is not content; the design says "different content". Not tested.
4. **Not findings, stated so nobody chases them.** A shuffle of the input changes the names `harden[i]` and
   `if_confirmed[i]` (position), the first 1,000 kept past the cap and the shown content of a shared ID; the fuzz
   skips the shuffle comparison for those and compares every other plan byte for byte, except `sha256` and
   `input.clear_plan_sha256` (the input's bytes changed). A hostile value that is itself a list gets another `x-`
   subject when reordered; the shuffle leaves lists of mixed things alone.
5. **Oracle limits.** Rows whose targets are not plain IDs (their `x-` form) are not checked for `candidates` and
   `wait_for`; H03 and H09 read `measures[].status` and `min_status` as printed; H24 (a pack) is not checked, no pack
   exists in this slice. Scope cuts are rare in the default run (about 1 seed in 150); `HARDEN_FUZZ=1500` meets them.

## The fix round after the final gate (planner side)

Built against design 14 and the three reviews of the gate; the linter was written apart and not read by this side.

- **Done as the design says:** overlapping measures re-checked one after another (the later's baseline, lock-out check and
  notice follow the earlier's last verification); no `--as-of` is no date and CLEAR's date is never the plan's; the years
  2000 to 2999; the shortest period for a row whose step cannot be told; a damaged severity is `CRITICAL`; the `lift`
  option and an empty `breaks` say what is not known; a second person is never the approver (the system owner where the
  approver is the incident lead); `wait_for` names are verbs at targets, at most 20 (`scope-unhandled@plan`,
  `review-coverage@N`) with `handover.hardening_handback`; the plain plan is always the comparison for the linter; one
  rules hash (`hash rules`, CLI and MCP); no `reviewed` or `tested` from a file; the screen is the design's lists, with
  spacing, fillers, look-alikes and underscores read through; a pack is shown in Markdown, cannot refuse a plan, is opened
  without a link race and counts what it leaves out.
- **A choice the design left open:** the mark that a plan was made with a pack is a line in `context.notes`, as the linter
  refuses an unknown key of the plan or of the block. The commands' and the server's answers carry `private` as before.
- **A rule that was only in the reader's table is gone:** the reader's old extra patterns ("stop the antivirus service",
  "delete all backups" and the like) are no longer withheld, since the design's rule is that the reader holds the linter's
  lists and no others. A text of that kind is data under its own key and a person approves the step.
- **Oracle and tests rewritten, not loosened:** the oracle knows the new dates, the periods, the names of `wait_for` and
  the re-checks; the pinned bytes of the scenarios are the new ones; the tests that encoded the old reading are changed
  in the same commits as the behaviour.
