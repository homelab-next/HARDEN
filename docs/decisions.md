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
  planner's reader and `rules/danger.toml` hold exactly them. A text that holds one is withheld, never a reason to
  refuse the plan; the linter accepts a withheld text and refuses only a shape that is shown. The planner never writes
  an input ID into a question.
- **Giving everyone administrator rights is a weakening phrase (design 6.2),** in either order of its words.
