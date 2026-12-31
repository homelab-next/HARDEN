# Owner decisions (these override the design and plan where they differ)

Dated 2026-12-06.

- Name `HARDEN: Halt Attack Routes, Deploy Enhancements, Normalize`. Package `attackharden`, command `hardenplan`.
  Apache-2.0. Public library; owner-specific data lives in a separate private overlay (`FAMILY_PRIVATE_DIR` / `--context`).
- HARDEN only produces plans. It takes no action, makes no network contact and holds no credentials.
- Follow what HUNT and CLEAR learned: independent linter written apart from the planner, adversarial reviews before
  anything is trusted, the shared data contract from the first commit (describe, catalogue, library-answer, exit code 3),
  the one private overlay (`--context DIR` or `FAMILY_PRIVATE_DIR`, own subfolder `harden/`), nothing required or
  refused (missing input degrades with stated defaults), only a person passes gates.
- Input from CLEAR's hand-over (`handover.harden`), HUNT's evasion gaps (`hunt gaps`), ATT&CK mitigations.
- Severity words, roles and effect labels are the ones CLEAR uses.

## Drafting written measures (2026-12-31)

- A drafting tool like CLEAR's: `attackharden.draft` lets a model draft a written measure from public text only, and the
  library's check and the danger screen accept or refuse it. It is run by hand and is the one part that contacts a
  network and writes files (`llm.py`, `draft.py`, `run.py`); no other module imports them. A draft counts for nothing
  until a person or another model reviews it.

## Review B2 rulings (2026-12-06)

- **A lift by CLEAR waits for what replaces it.** A temporary measure that CLEAR lifts itself and that has covering
  HARDEN measures gets `wait_for` (the sorted final verifications of those measures) in `handover.clear[]`; the
  normalize question asks the response to hold its lift until then. HARDEN still plans no lift of its own (H17). Lint I22.
- **An unknown reversibility is `no`.** Every measure below `drafted` has `decision:irreversible:M` before its pilot, no
  rollback test, two people, and `apply-pilot` and `apply-rollout` read `no`. Lint I15.
- **An unreviewed classes row is the lock-out pair.** Every row whose `status` is not `reviewed` reads as `auth-path`
  and `network-path` for the linter and the planner. Lint I13.
- **Overdue can happen.** A period starts on `due_start = min(clear_as_of, as_of)`, stored on the row; `due = due_start +
  period`. The 7-day period of `isolate-host` and `block-endpoint` stays (emergency workaround, NIST RS.MI.N1), and every
  row shows its reason in `period_why`. Lint I18, I29.
- **Honest output is not refused.** A withheld or over-long text raises the gate of changing steps only; `--as-of` may
  differ from CLEAR's date; a lone surrogate makes the hash "not verified"; `m1032` is read as `M1032`; scopes up to
  5,000 hosts are planned whole; steps that share an ID, and rows past the caps, are said in `incomplete[]`. What is
  unsafe is still refused.

## Review B3 rulings (2026-12-07)

- **One screen for command shapes (B3-1).** The linter's command-shape patterns are the single list (design 6.1); the
  planner's reader and `rules/danger.toml` hold at least them (planner-only extras only withhold more). A text that holds one is withheld, never a reason to
  refuse the plan; the linter accepts a withheld text and refuses only a shape that is shown. The planner never writes
  an input ID into a question.
- **Giving everyone administrator rights is a weakening phrase (design 6.2),** in either order of its words.
- **CLEAR reads `wait_for` (B3-3).** `handover.clear[].wait_for` is read by CLEAR, which holds its lift until what it
  names is done (CLEAR's change is under way). Where `temporary_with_no_lift` is absent and the reader finds a CLEAR lift
  step for the target, `clear_lifts = true` and HARDEN plans no second lift. For a shared step ID the union of the
  targets is used for `candidates` and `wait_for`. Stop condition: the response plan lifts a measure before what
  `wait_for` names is done: go back to the response.
- **An empty scope covers every target for H16,** as for H11 (B3-10). **A typed `status` in the classes table is
  ignored** by the linter and the planner: every row reads as the lock-out pair (B3-9).
- **A cut scope is held (B3-2, B3-4).** A cut keeps every target of a temporary measure, caps the merged scope per
  mitigation (not per row), and stops at a total of 20,000 scope entries over all measures (design 1.3). Where a host was
  left out, `decision:unhandled:M` stands before every `lift@X` and before the hand-over, and the `wait_for` of every
  CLEAR-lifted row names it. Bounds are counts, never a clock; the performance targets are regression tests.
- **`incomplete[].lacks` is the reader's own words;** the linter's words go in `also`.
- **An adoption is verified (B3-7).** `verify-adopt@X` stands after `adopt@X` and before `record-owner@X`, with the same
  `only_if` as `adopt@X`; lint I16 no longer skips adopt.
- **An unmet `only_if` is a step not applicable** (finding of the build): it neither runs nor holds back what follows it, so
  on the default answers `record-owner@X` runs and the hand-over proceeds. The linter accepts a plan with no
  `record-owner@X` where no `adopt@X` exists, and refuses an adopt with no `record-owner@X`.

## Final gate rulings (2026-12-07)

- **Overlapping measures are re-checked one after another (F2).** Where overlapping lock-out measures are rolled out
  one after another, the later measure's `lockout-check`, `record-baseline` and `notify-affected` come after the
  earlier measure's final verification and before its own pilot (design H11, lint I17). *Overlap* is read from the
  class (every measure is a lock-out measure) and `where` (a common entry, or either empty).
- **The plan's date is never CLEAR's date (F3).** With no `--as-of` there is no date (default `no-date`): `as_of` and
  `input.as_of` are `null` and nothing is overdue, while `due_start` still uses CLEAR's date where it is usable. An
  invalid or absurd date (anything but a real date from 2000 to 2999) is no date, for CLEAR's `as_of` and for `--as-of`.
- **A shared step ID, or a temporary ID with no step, is the most cautious (F4).** Its period is the shortest of the
  rules' periods (7 days, halved to 3 at HIGH), never the default (design 3.4, lint I18).
- **A damaged severity is CRITICAL (F5).** `declaration.severity` that is there and is null, or not a word, reads as
  CRITICAL; only an absent key is LOW (design 1.2).
- **No false comfort in the texts (F6).** The `lift` option does not claim covering measures are verified where there
  are none, and an empty `breaks` reads `(not stated)`, never "breaks nothing" (design 3.4, lint I06, I20).
- **The plain plan is always compared (final gate, H1).** I31 runs for every plan made from an input, with or without a
  `context` block; the caller builds the plan without a pack and passes it (a plan made with no pack is its own plain
  plan). Approver, second person, decider, owner and the rows of `defaults[]` and `incomplete[]` never change, and
  the approver of a step is never its second person (I04, I31).
- **The whole screen is one list in the design (final gate, H2).** Design 6.1 to 6.3 state every class's patterns as
  fenced blocks; the linter's lists equal them, and the planner's reader, the pack's reader and `rules/danger.toml` hold
  at least them, and the planner may withhold more (design 6.3). The linter refuses only what they match; what the reader withholds it accepts. A joined weakness and a
  pack item are screened by the same lists, and an item that fails is left out of the pack, never a reason to refuse
  the plan.
- **A lint line never carries the plan's text (final gate, M1).** Values are shown by the design's vocabulary, a number
  or a short hash, never raw; one printable ASCII line of at most 300 characters (design 5.1).
- **A review is a claim written in a file (final gate, M1 of review 3).** `reviewer = "person:x"` in a data file is never
  evidence: no record authenticates anything in this slice, so no plan states `reviewed` or `tested`; the linter
  refuses one unless its caller names the authenticated subject (I32). There is one rules hash, the plan's
  `rules_sha256`, which `hash rules` prints and a review of the rules must name (design 8).
- **The round trip with CLEAR is stated, one way, and never drops a hold (final gate).** Every `wait_for` name is a
  verb at a target (`verify-rollout@M`, `scope-unhandled@plan`, `review-coverage@N`: the last two replace
  `decision:unhandled:M` and the overflow), at most 20 names, so CLEAR's reader keeps every row; CLEAR holds a lift it
  cannot read whole; the executor carries HARDEN's ledger to the hold decision; `handover.hardening_handback` is the
  minimal section that says so, required where a `wait_for` is (I22, I33). Hashes run CLEAR's plan with holds to
  HARDEN's plan to CLEAR's plan without holds, and never back; the plan of record is that last pair, and a CLEAR plan
  with a `hardening` block is not an input (design 3.3). This replaces the `decision:unhandled:M` name of B3-2/B3-3.
- **Every text is the plain plan's (confirming gate, N1).** I31 compares every text of the plan with the plain plan
  (step texts, questions, option meanings, stop conditions, row and measure texts, `min_status`, `as_of`, `standing.rules`).
  A pack adds items and labelled notes (design 7), never a changed text. `how`, `window` and `approver_holder` are pack
  fields: a plan with no `context` block holds none. The caller rebuilds the plain plan from the input it names with
  its own flags, never from the plan's own claims.
- **`standing.rules` is a status word (confirming gate, N3).** One of the six words of design 8, and the plain plan's
  value (I04, I31); "reviewed by the CISO" or another case is refused like any unknown word.
- **The hold sentence, the known actions, a damaged declaration (confirming gate, F4 to F6).** The question of a held lift
  holds the design's sentence (I22). An action word the design's list does not know has the shortest period, and a
  `declaration` that is present and no object reads CRITICAL like a null severity (I18, I05). The planner's screen may
  withhold more than the design's lists (6.3).
- **The known actions follow CLEAR's lifts (2026-12-07).** `block-egress` is no CLEAR action and leaves the list;
  `restrict-resource` (lift: `lift-restriction`) joins it. `quarantine-mail` and `quarantine-file` are temporary in
  CLEAR with no lift, so they stay unknown and get the cautious 7 days.

## Confirming review 2 rulings (2026-12-07)

- **The linter compares the whole plan.** With `--from A` the whole plan is held to the plain plan by generic deep
  comparison (I31); the only differences allowed are the allow-list of design 7 (the `context` block; `how`, `window`,
  `approver_holder`; a shortened period with its
  `period_why` and the decision's due; the fixed note), and only with a `context` block that accounts for each. No pack
  of this slice raises a gate, adds a step, edge, decision or option, or changes an order, so none is accepted.
- **A `context` block is never trusted alone.** Each pack field has its `used` line; `pack_sha256` is 64 hex; every
  lint answer of a plan with a pack carries "pack text is not verified without the folder". `lint` takes no
  `--context`.
- **A wave is derived.** It is the longest chain of `edges[]` through decisions (I03). A decision's `due` is its row's
  (I18). `standing.weakest` is exactly the weakest measure (I29). A `clear[]` entry says what its row says (I22).

## Confirming review 3 rulings (2026-12-07)

- **A pack adds nothing to `classes`, `because` or `labels_defaulted` (M1).** Allow-list item 4 of design 7 is gone, and
  the linter compares those lists item for item, in order, with or without a `context` block. If a later slice needs an
  appended item, it adds the path to the design first, with a `used` line per item and an item that is an ID of its kind.
- **The `context` lists hold text only (L1)**: `used`, `defaults`, `refused`, `unused` and `notes`, each item one line.
- **The linter never crashes on a wrong type (L2).** A failure of any check, or of reading the plan, is a refusal line
  that names an invariant; a test feeds every leaf of a plan a value of another type.
- **The planned measures are the input's (L3).** With `--from`, a measure the input does not name is refused (I31); no
  `lint --mitigation` flag is added, and the plain plan the caller supplies is never the source of a measure.
- **A non-text `where` item is dropped before counting, and noted (S1)**, by the planner and the linter alike (design 1.3
  rule 6). This replaces the earlier reading that counted it in its `x-` form.
