# Status: not yet to be trusted

Read this first. Nothing here is ready to be relied on in a real incident: every measure is `skeleton` or `external`
(two are `external`), nothing is reviewed, every content row is a draft, MITRE's text is never an instruction, and
HARDEN takes no action.

- **What is built:** the library (every MITRE mitigation by ID, read-only), the planner (`plan`), the linter (`lint`),
  the hand-over to CLEAR, HUNT or ASSESS (`handover --to`), eight invented scenarios, the private overlay (`--context`), and the command
  line and a read-only MCP server over all of it. `python3 -m attackharden check` and the whole test suite pass.
- **Drafting, optional:** `python3 -m attackharden.draft` lets a model draft a written measure; a person or another
  model reviews it, and nothing counts before that. It alone calls a network and writes files.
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
