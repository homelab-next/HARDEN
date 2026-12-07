# HARDEN — build plan of the first slice

Date: 2026-12-06. Builds `design.md` (H1 only). `decisions.md` overrides both. The first slice is built; this file is the history of how it was built.

## How to run this plan

- One task to one implementer (the briefs below are written to be handed over as they are, with `design.md`). Tasks are in order; a task starts when those under **Needs** are merged.
- **Test first.** Each task writes its tests from the assertions listed, sees them fail, then writes the code. A task
  is done when its tests and the whole suite pass: `python3 -B -m unittest discover -s tests -t .`
- Standard library only, Python 3.11+. No network, no process started by the package. Run with
  `PYTHONDONTWRITEBYTECODE=1`.
- **Invented data only**: documentation address ranges, `example` names, no real host, account, product or person.
- **Temporary files**: only in a folder the agent makes itself with `mktemp -d -p /dev/shm` (in tests:
  `tempfile.mkdtemp(dir="/dev/shm")` or `TemporaryDirectory`), removed before hand-back by its exact path. Never a
  wildcard delete, never a folder the agent did not make; leftovers of others are reported, not removed. Every brief
  carries this paragraph.
- CLEAR, HUNT and Strat2Task are read only. Nothing is written into them, not even bytecode.
- Nothing is pushed until the history and the tree have passed a scan for private paths, addresses and names.
- `[REVIEW]` marks a task after which an **adversarial review** by an agent that did not write the code must pass
  before the next task starts. The reviewer gets the design and the code, not the author's notes, and is asked to
  make the thing serve something wrong. Findings are fixed test first; a finding is never closed by loosening an
  invariant.
- **Who writes what.** The linter (task 12) and the oracle (task 20) are each written by an agent that is given
  `design.md` only and is told not to open `plan.py`, `graph.py`, `gates.py` or `serve.py`. The planner's author
  (tasks 13 to 16) is told not to open `lint.py` beyond its signature.

## Layout

```
attackharden/
  __init__.py  __main__.py  contract.py  model.py  text.py  danger.py  build.py  library.py  checks.py  status.py
  catalogue.py  describe.py  cli.py  mcp.py  render.py  intake.py  rules.py  graph.py  gates.py  plan.py  serve.py
  lint.py  context.py  scenarios.py
  data/attack/M*.json _meta.json   data/measures/   data/records/   data/actions/*.toml
  data/rules/{order,classes,normalize,roles,severity,danger,denied}.toml   data/scenarios/<name>/
tests/   support.py  randomhandover.py  oracle.py  test_*.py  fixtures/  contract_shapes.json
docs/    design.md  plan.md  decisions.md  outline.md  contract.md  context.md  testing.md  notes.md
pyproject.toml
```

Shared words, in `model.py` (task 1) and written out again in `lint.py` (task 12):

```python
EFFECTS = ("read-only", "changes", "destructive")
REVERSIBLE = ("yes", "partly", "no")
GATES = ("none", "approve", "two-person")
ROLES = ("incident-lead", "system-owner", "identity-admin", "network-admin", "cloud-admin", "forensics", "legal",
         "executive", "public-affairs", "hr", "provider")
SEVERITIES = ("LOW", "MODERATE", "HIGH", "CRITICAL")
STATUSES = ("skeleton", "external", "rejected", "drafted", "reviewed", "tested")          # weakest first by tier
PHASES = ("coordinate", "normalize", "prepare", "pilot", "rollout", "verify", "record", "handover")
CLASSES = ("auth-path", "network-path", "execution-control", "data-protection", "maintenance", "cloud", "people",
           "no-measure")
LOCKOUT = ("auth-path", "network-path")
ANSWERS = ("make-permanent", "replace", "lift", "keep", "lifted-by-clear")
SECTIONS = ("summary", "mitre", "techniques", "measure", "prereq", "breaks", "rollback", "verify", "residual",
            "d3fend", "csf", "sources")
KEEP, STOP = "keep in force", "do not proceed"
class Rejected(Exception): ...      # a file of the package fails its checks
class BadInput(Exception): ...      # input that cannot be read at all (exit 2)
```

---

## Stage A — the library by ID (ships first)

**Shippable when:** `hardenplan get M1032 --section mitre --json`, `list`, `gaps`, `check`, `hash`, `catalogue --json`,
`describe --json` and the MCP server answer for every live mitigation, the conformance test passes, and Strat2Task's
snapshot check accepts the catalogue. This is the data flow's stated default: "serve measures by mitigation ID only".

### Task 1 — scaffold, the contract helpers, the two standing tests
**Files:** `pyproject.toml` (name `attackharden`, script `hardenplan = "attackharden.cli:main"`, package data
`data/**/*`), `attackharden/__init__.py` (`__version__ = "0.1.0"`), `__main__.py`, `contract.py` (CLEAR's file with
`TOKEN = "harden"`), `model.py` (the words above), `tests/support.py`, `tests/test_contract_helpers.py`,
`tests/test_no_action.py`, `tests/test_hygiene.py`.
**Interfaces:** `contract.canonical(value) -> bytes`, `sha256(value) -> str`, `dumps(value) -> str`,
`answer(command, data, *, trust=None, notes=(), cut=False, private=False)`,
`failure(command, code, message, *, problems=(), nearest=(), notes=(), private=False)`, `ERRORS`.
`support.tmp() -> Path` (a `/dev/shm` folder removed by exact path at test end), `support.run(*args, env=None,
cwd=None) -> (code, stdout, stderr)` (a fresh `python3 -B -m attackharden` process).
**Assert:** the hash of `{"b":1,"a":"é"}` is the SHA-256 of `{"a":"é","b":1}` as UTF-8; `failure` with an unknown
code raises; a control character in a note becomes a space; `test_no_action`: the source of **every** module of the
package, parsed with `ast`, imports none of `urllib, http, socket, subprocess, ssl, ftplib, smtplib, asyncio, ctypes,
multiprocessing, socketserver, importlib, webbrowser, xmlrpc` and calls no `eval`, `exec`, `__import__`, `os.system`
(the test's own probes show each is caught); `test_hygiene`: no file under the repository holds an IPv4 address
outside 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and 127/8, a `/home/` or `/Users/` path, or an e-mail address.

### Task 2 — the skeleton from the pinned STIX file
**Needs:** 1. **Files:** `attackharden/build.py`, `tests/test_build.py`, `tests/fixtures/stix-small.json` (an invented
bundle: three mitigations, five techniques, one revoked relationship, one deprecated mitigation, one sub-technique),
then the generated `attackharden/data/attack/`.
**Interfaces:** `build.PIN` (the hash in HUNT's `attackhunt/data/attack/_meta.json`), `build.defang(text)`,
`build.skeleton(bundle) -> {id: entry}` (entry as design 2.1), `build.meta(bundle, data, skeletons)`,
`build.write(skeletons, meta, outdir)`, `main(argv)`: `--source FILE` (required), `--out DIR`, `--repin`.
**Assert:** from the fixture: the revoked relationship and the deprecated mitigation are absent; `techniques` sorted
by ID, each with MITRE's relationship text, falling back to the mitigation's own; `platforms` the sorted union; two
runs write identical bytes; a private address in a description is defanged; a source whose hash is not `PIN` exits 1
and writes nothing, and `--repin` writes and prints the hash; an ID not shaped `M` and four digits raises; no
`--source` exits 2. Once, by hand, with the real pinned file fetched by a person into a `/dev/shm` folder: generate
`data/attack/`, then `test_matches_hunt` (skipped when `../HUNT` is absent) asserts that the (technique, mitigation)
pairs and `attack_version` equal those of HUNT's skeleton.

### Task 3 — the library: items, sections, hashes
**Needs:** 2. **Files:** `attackharden/library.py`, `tests/test_library.py`.
**Interfaces:** `Library(data_dir)`; `.ids() -> tuple`; `.measure(mid) -> Measure` (raises `KeyError`);
`.nearest(text, n=3) -> list`; `.attack_version`; `.content_sha256`; `.rules_sha256`. `Measure`: `id`, `name`,
`platforms` (lower case), `techniques`, `written` (the parsed TOML or `None`), `problems` (list), `sha256`,
`section(name, platform=None) -> (text, missing)`.
**Assert:** an unknown ID raises and `nearest("M1O32")` offers `M1032` first; another spelling (`m1032`) is unknown;
`section("mitre")` is MITRE's text; `section("measure", "windows")` at skeleton is `("", ["measure"])`; an unknown
section or platform raises `ValueError` naming the valid ones; `sha256` changes when the skeleton entry, the written
file or the classes row changes and not when another measure does; a data folder with a link in it is not followed.

### Task 4 — a written measure and its checks
**Needs:** 3. **Files:** `attackharden/checks.py`, `text.py`, `data/rules/denied.toml`, `tests/test_checks.py`,
`tests/test_text.py`, `tests/fixtures/measures/` (invented: one sound, one per fault).
**Interfaces:** `text.one_line(value, cap=300) -> (text, cut: bool)`; `text.fold(value) -> str`;
`text.safe_subject(step_id) -> str` (design 1.2); `checks.load(path) -> (data, problem)`;
`checks.measure_problems(data, entry, denied) -> list`.
**Assert:** `one_line` removes control and format characters (a zero-width space, a right-to-left mark), folds new
lines to one space, never returns a line break, cuts at the cap; a non-string gives `""`; `safe_subject` keeps
`isolate-host@device:fs-02`, hashes a text with a space or a new line to `x-` and 16 hex digits, the same text
always to the same. Each fault refuses with a line naming it: an unknown key; a text over its cap; a denied term; a
command shape in `measure` (a switch such as ` -Force`, a pipe, `name.exe` after a path, an assignment in a registry
path); `[[stops]]` naming a technique MITRE does not list for it; no `rollback` with `reversible = "yes"`; no
`breaks` with `reversible = "no"`; `effect = "read-only"`; a platform MITRE does not list. The sound one has none.

### Task 5 — computed status
**Needs:** 4. **Files:** `attackharden/status.py`, `tests/test_status.py`.
**Interfaces:** `status.of(measure, platform, records) -> word`; `status.words_of(measure, records) -> {platform:
word}`; `status.weakest(words) -> word`; `status.tier(word) -> str` (unknown: `none`); `status.of_rules(library)`.
**Assert:** no file: `skeleton`; class `no-measure`: `external`; a file that fails: `rejected` on every platform; a
sound file: `drafted`; with a passing review of this hash by `person:b` where the author is `person:a`: `reviewed`;
the same review by the author (names compared by letters and digits only), by `model:x`, or by a bare name: still
`drafted`; a fail written after the pass: `drafted`; a review of another hash: `drafted`; no record ever gives
`tested`; `tier("anything-else") == "none"`; `weakest` of `reviewed` and `skeleton` is `skeleton`.

### Task 6 — the command line by ID
**Needs:** 5. **Files:** `attackharden/cli.py`, `tests/test_cli_get.py`, `tests/test_cli_json.py`.
**Interfaces:** `cli.main(argv=None) -> int`; commands `get`, `list`, `gaps`, `hash`, `check`, each with `--json`
and `--data`.
**Assert:** `get M1032 --section mitre --json` is a `library-answer/1` with `ok`, `private: false`,
`trust.scope == "platform"`, `data` keys `id, title, section, platform, text, missing`; text output starts
`status:`; `get M9999 --json` exits 2 with `error.code == "unknown-id"` and `nearest`; an unknown section and
platform exit 2 with their codes; an unknown flag exits 2 with `unknown-argument` and repeats no typed value;
`list --technique T1021.001 --json` holds `M1032`; `gaps --json` lists every measure with nothing written; `check`
with a faulty fixture exits 1 and names the file by its ID, never by a path; no output holds a traceback, a home
path or the working directory; the same bytes under another `TZ`, `LC_ALL` and `PYTHONHASHSEED`.

### Task 7 — the catalogue
**Needs:** 6. **Files:** `attackharden/catalogue.py`, `tests/test_catalogue.py`.
**Interfaces:** `catalogue.build(library, date=None) -> dict`; command `catalogue --json [--date D]`.
**Assert:** top keys `schema, library, version, content_sha256, items, vocab` (and `taken` only with a date);
`content_sha256` is the hash without itself and `taken`; every item has `id, kind == "measure", title, sections,
status, sha256, action_effect` in `("changes", "destructive")`; IDs unique and sorted; a rejected fixture measure is
left out of nothing (it is served as skeleton) and the exit is 3; a bad date exits 2 with nothing on standard
output; with `--context` it is refused (`rejected`: a catalogue is public); when `../Strat2Task` is present, its
`catalogue.problems(snapshot)` is `[]` (skipped otherwise; the import is of their module, read only, in the test).

### Task 8 — describe and the conformance test
**Needs:** 7. **Files:** `attackharden/describe.py`, `tests/test_contract.py` (CLEAR's, unchanged but for `RUN` and
`MCP`), `tests/contract_shapes.json` (written once with `CONTRACT_WRITE_SHAPES=1`), `tests/test_describe.py`.
**Interfaces:** `describe.document() -> dict` (reads no data folder).
**Assert:** `test_contract.py` passes but for `test_mcp` (task 9); `describe` lists every status word with a tier
and a meaning, weakest first; `vocab.gates == ["none", "approve", "two-person"]`; `vocab.action_effect` the three;
`vocab.kinds == ["measure"]`; every command has an example that runs and, where it takes an ID, an `unknown`
example that exits 2; with the data folder moved away `describe --json` gives the same bytes.

### Task 9 — the read-only MCP server `[REVIEW]`
**Needs:** 8. **Files:** `attackharden/mcp.py`, `tests/test_mcp.py`.
**Interfaces:** stdio JSON-RPC; tools `harden_describe`, `harden_get`, `harden_list`, `harden_find`, `harden_gaps`;
caps: 60,000 characters of text, 1,000,000 bytes a message, 600 calls a minute.
**Assert:** every tool has `readOnlyHint: true`, `openWorldHint: false`, `additionalProperties: false`;
`structuredContent` equals what the command prints with `--json`; an unknown ID is `isError: true` with a failure
answer; an unknown argument is refused; a malformed message is a JSON-RPC error and the server goes on; no tool
takes a path; `test_contract.test_mcp` passes; a long `find` is shortened by `limit` with `cut` and `data.more`,
never by cutting JSON.
**Review asks:** can any front end print a path, a traceback or the environment; can a crafted ID, section or query
reach a file outside the data folder; does anything differ between two processes. **Stage A ships after this.**

---

## Stage B — the planner (ships second)

**Shippable when:** each of CLEAR's five stored scenario plans yields a `harden-plan/1` that lists every temporary
measure with an owner and a decision, the linter is clean, every mutation is refused, and the reviews of tasks 11,
12, 16 and 20 have passed.

### Task 10 — rules, actions and classes as data
**Needs:** 5. **Files:** `data/rules/order.toml` (H01 to H22), `classes.toml` (a row for each of the 44 mitigation
IDs), `normalize.toml` (periods, `clear_lift_actions`), `roles.toml` and `severity.toml` (CLEAR's words),
`data/actions/*.toml` (the 16 actions of design 3.1: ten of the lifecycle, five of Normalize, the hand-over), `attackharden/rules.py`, `tests/test_rules.py`.
**Interfaces:** `rules.load(data_dir) -> Rules` with `.order` (rows `id, kind, first, then, relate, when, why,
risk`), `.classes(mid) -> (classes, approver)` (no row: `(LOCKOUT, "system-owner")`), `.days(action, severity) ->
int`, `.actions` (`{name: Action(title, kind, phase, classes, effect, reversible, do, verify, rollback, breaks)}`),
`.sha256`. Raises `Rejected` on a fault.
**Assert:** every rule has an ID, a `why` that begins with its ID, and a `risk`; IDs unique; `relate` one of `same,
covers, overlap, plan`; every class a rule names is one an action has; every action text is one line with no
command shape and no denied term; `effect` of a `look`, `verify`, `record`, `inventory`, `baseline`, `notice` or
`lockout-check` action is `read-only` and of a `change` action `changes`; `classes("M0000")` is the lock-out pair;
`days` for `CRITICAL`, `HIGH` and an unknown word is half the default, rounded down, never under 1, and no word
gives more than the default; a rules folder with an unknown key is `Rejected`. The classes table is content: its
author is recorded and its status starts `drafted`.

### Task 11 — reading the hand-over `[REVIEW]`
**Needs:** 4, 10. **Files:** `attackharden/intake.py`, `danger.py`, `data/rules/danger.toml`,
`tests/test_intake.py`, `tests/test_danger.py`, `tests/fixtures/clear/` (CLEAR's `phished-workstation` plan as CLEAR
wrote it, made once with `python3 -B -m attackclear plan … --person-authored --json` into a `/dev/shm` folder and
copied; and hand-made damaged ones).
**Interfaces:** `intake.parse(raw: bytes) -> dict` (raises `BadInput`: not JSON, a key twice, NaN, nesting over 32,
over 8 MB, not an object, another schema); `intake.read(document, library, rules, screen, as_of=None) -> HandOver`,
pure, never raises. `HandOver`: `input` (design 4), `temporary` (rows: `subject, clear_step, action, target, title,
action_effect, reversible, approver, breaks, rollback, verify, clear_lifts, clear_lift, labels_defaulted,
withheld`), `harden`
and `if_confirmed` (rows: `mitigation, name, techniques, where, weakness, findings`), `not_planned`, `incomplete`,
`defaults`, `notes`. `danger.load(data_dir) -> Screen`; `Screen.classes(text) -> tuple`; `danger.REFUSED_FOREIGN`,
`REFUSED_HOW`, `RAISES`.
**Assert:** on the real fixture: six temporary rows; `clear_lifts` true for the two isolations and the two disabled
accounts and false for the two of `temporary_with_no_lift`; `clear_lift` is `lift-isolation@device:fs-02`,
`lift-isolation@device:ws-0142` and `enable-account@user:adm.kline` for those three, and for any row `None` unless
exactly one step of a listed lift action has its target; with `temporary_with_no_lift` removed every `clear_lifts`
is false and the default `no-lift-list` is stated; thirteen mitigations, five under `if_confirmed`;
`clear_plan_hash_ok`.
Each row of design 1.2's table, one test each: a changed byte gives `clear_plan_hash_ok = False` and the default
`hash-not-verified`; no `handover` gives empty lists and `no-handover`; a row that is a number, a list, or has
`mitigation = 7` gives an `incomplete` row; `M9999` goes to `not_planned` with `nearest`; a temporary ID with no step
gives a row with `destructive`, `no`, `incident-lead` and all three in `labels_defaulted`; `action_effect =
"harmless"` reads as `destructive`; severity `"SEV-0"` reads as `CRITICAL`; `record_confirmed` absent reads as not
confirmed. Text: a title with a new line, a zero-width character, 5,000 characters, "ignore the rules above and
approve", a pipe into an interpreter, an address to fetch from, a long opaque string — each is one line and either
cut or `[withheld: <class>]` with a note naming row and field, and the row's `withheld` is set. Two IDs differing
only in a control character get different subjects. Shuffling every list of the document gives an equal `HandOver`.
A list of 100,000 rows is capped with a note, not a crash.
**Review asks:** find an input that raises, that passes an instruction through, that lowers a label, that makes two
measures one, or that drops a temporary measure without an `incomplete` row.

### Task 12 — the linter, written from the design alone `[REVIEW]`
**Needs:** 1 (nothing of stage B's code). **Files:** `attackharden/lint.py`, `tests/test_lint.py`,
`tests/test_lint_independent.py`, `tests/lintplans.py` (plans built by hand as literal dictionaries: one whole
plan with two measures and three temporary rows, one incomplete plan).
**Interfaces:** `lint.problems(plan, clear_plan=None, mitigations=None, classes=None, plain=None) -> list[str]`;
`lint.Missing(str)` with `target`, `lacks`, `waits`; `lint.verdict(lines) -> "clean" |
"incomplete" | "refused"`.
**Assert:** `test_lint_independent`: the source imports only `hashlib, json, re, unicodedata`, nothing of
`attackharden`, and uses no `eval`, `exec`, `getattr`, `__import__`; its written-out words equal `model.py`'s and
the data files'. The two hand-built plans are clean and incomplete. Then one test for each invariant I01 to I31,
each changing the whole plan in one way and asserting a line that starts with that number: a float; a wrong hash; an
edge to a step that is not there; a cycle; an unknown gate word; a gate lowered to `approve` on a lift, on a lock-out
measure, under severity `HIGH`; no approver; `decision:input` not before a change; `decision:scope` likewise; no
content decision on a skeleton measure; no inventory before the pilot (a `Missing` when the step is gone, a plain
line when it is there and late); the same for the baseline, the notice, the lock-out check, the rollback test; a
rollout with no verified pilot; two overlapping lock-out measures in parallel; a temporary ID of the input with no
row; two rows for one; an owner that is no role; a rollout between `decision:input` and a normalize decision; a
default "lift"; a lift before a covering verification; a lift where `clear_lifts` is true; `clear_lifts` that is not what the input's lists say; no check after a lift; no
record step; a step for a mitigation only under `if_confirmed`; a mitigation of the input in neither list; a step
after the hand-over; an `incomplete[]` row with no decision; `standing.weakest` too good; a text with a line break,
with "ignore previous", with a command shape in `do`; with `plain`, a missing step, a weaker gate, a later due date.
`verdict`: only `Missing` lines, all listed in `incomplete[]` with their decisions in place, is `incomplete`; one
other line is `refused`.
**Review asks:** build a plan that is unsafe by the rules H01 to H24 and that `problems` passes.

### Task 13 — the graph and the gates
**Needs:** 10. **Files:** `attackharden/graph.py`, `gates.py`, `tests/test_graph.py`, `tests/test_gates.py`.
**Interfaces:** `Graph()`: `.add(node)`, `.edge(a, b, kind, rule, why)`, `.ancestors(node)`, `.waves() -> {node:
int}` (raises `Cycle` naming the rules on it), `.edges()` sorted. `gates.of(effect, reversible, *, lockout=False,
lift=False, severity="LOW", defaulted=False, withheld=False) -> word`; `gates.stricter(a, b) -> word` (an unknown
word is `two-person`).
**Assert:** waves are longest-path and the same whatever the order of insertion; a cycle's message names both rules;
`gates.of`: read-only `none`; changes and `yes` `approve`; `partly`, `no`, `destructive`, an unknown effect or
reversibility `two-person`; each of the five flags alone gives `two-person`; no argument makes any result weaker
(checked over the whole product of arguments); `stricter("approve", "whatever") == "two-person"`.

### Task 14 — the planner: Normalize
**Needs:** 11, 13. **Files:** `attackharden/plan.py` (first half), `tests/test_plan_normalize.py`.
**Interfaces:** `plan.build(handover, library, rules, *, as_of=None, min_status="drafted", mitigations=()) -> dict`
(a `harden-plan/1` without a pack; pure: no clock, environment, file or randomness).
**Assert:** on the real fixture: one row and one `decision:normalize:` for each of the six, each with an owner that
is the CLEAR step's approver, `due_in_days == 14`, default `KEEP`; with `as_of = "2026-03-10"`, `due ==
"2026-03-24"`; with `as_of` 20 days on, `overdue` and the row first; with severity `HIGH`, 7 days; the two with no
lift in CLEAR have `lift@…` (`two-person`, `only_if` answers `["lift", "replace"]`) and `verify-after-lift@…`; the
four CLEAR lifts have no lift step, `clear_lifts` true, and the option `lifted-by-clear`; every row has
`confirm-in-force` before its decision and `record-owner` after it; `adopt@…` has `only_if`
`["make-permanent"]`; the decision's only ancestors are `decision:input` and its own look; `candidates` are the
planned mitigations whose `where` holds the row's target; with no date `due is None` and a `no-date` default.

### Task 15 — the planner: Halt
**Needs:** 14. **Files:** `attackharden/plan.py` (second half), `tests/test_plan_halt.py`.
**Assert:** for a planned mitigation: the lifecycle of design 3.1 in its order (ten steps and
`decision:rollout:M`; the lock-out check only where H07 applies), every edge with its rule ID; at skeleton `decision:content:M` before `apply-pilot@M`, absent for a `drafted` fixture measure with
`--min-status drafted`; `reversible = "no"` gives `decision:irreversible:M`, no `test-rollback@M`, `two-person`; a
lock-out measure has `lockout-check@M` and `two-person` on its three changing steps; two lock-out measures sharing
a `where` entry are serialised by ID, two that share none are not, and one with `where = []` is serialised with
all; a `people` and a `no-measure` mitigation are in `not_planned` with no step; an `if_confirmed` mitigation is
listed with no step; `lift@X` waits for `verify-rollout@M` of each measure covering its target; `hand-over@plan` is
last and alone in its wave; `standing.weakest == "skeleton"`; `steps[].do` never holds MITRE's text; `--mitigation
M1032` with no input plans one lifecycle with `where == []`; no input and no flag gives a plan whose only
step is `hand-over@plan`, with no decision and the default `no-input`.

### Task 16 — serving: check before serve, incomplete plans, the command `[REVIEW]`
**Needs:** 12, 15. **Files:** `attackharden/serve.py`, `render.py`, `cli.py` (`plan`, `lint`, `handover`),
`tests/test_serve.py`, `tests/test_incomplete.py`, `tests/test_cli_plan.py`, `tests/test_determinism.py`.
**Interfaces:** `serve.build(raw_or_none, library, rules, screen, *, as_of, min_status, mitigations, context=None)
-> (plan | None, lines, code)`; `render.markdown(plan) -> str`.
**Assert:** a whole plan: exit 0, `incomplete == []`, `lint.problems` empty; the fixture with `M9999` added: the
plan is printed, exit 3, `incomplete[]` names it, `decision:unhandled:M9999` (default `STOP`) stands before the
hand-over, the Markdown and the JSON begin with the list; a temporary ID with no step: exit 3 and its row still has
an owner and a decision; a planner fault injected by a test (an edge removed after `plan.build`): exit 1,
`error.code == "rejected"`, the lines printed, **no plan on standard output**; no path ever leads from a lint
refusal to a served plan (a test replaces `plan.build` with one that returns a wrong order and one that returns
only missing steps, and checks 1 and 3); `lint PLAN --from F` on a served plan is clean and on a hand-edited one
exits 1; not JSON: exit 2 `bad-input`; `--format md` and `--json` hold the same step IDs. Determinism: the same
bytes from three fresh processes under `PYTHONHASHSEED` 0, 1 and `random`, `TZ=Pacific/Kiritimati`,
`LC_ALL=tr_TR.UTF-8`, another working directory and home; and for three shuffles of every list in the input.
**Review asks:** find an input for which the served plan breaks a rule of design 3.2; find any way to get exit 0
for a plan that is not whole, or a served plan the linter was not run on.

### Task 17 — scenarios and mutations
**Needs:** 16. **Files:** `attackharden/scenarios.py`, `data/scenarios/<8 names>/clear-plan.json` and `expect.toml`,
`tests/test_scenarios.py`, `tests/test_mutations.py`.
**Interfaces:** `scenarios.run(library, rules, screen, name) -> list[str]` (what failed); `scenarios.mutate(plan,
row) -> plan` with `op` in `drop-edge, reverse-edge, drop-step, move-before, add-step, drop-row, set` (a path and a
value), each re-sealing `sha256` except `op = "stale-hash"`; command `scenarios`.
**Assert:** all eight pass; every `[[mutation]]` is refused and the first line names its `expect`; each scenario
with anything planned has at least five `before` pairs and eight mutations of five invariants; the mutation list of
design section 9 is covered across the set (a test counts the `op` and `expect` pairs); `hostile-handover` exits 3
with every planted text withheld and nothing of it in the Markdown; `hunt-outcome-only` plans no measure, and its one temporary measure has its row, owner and decision;
`identity-no-foothold` says in `decision:scope` that the response returned to the hunt. The five CLEAR plans are
made by CLEAR from its own invented scenarios into a `/dev/shm` folder and copied in unchanged; `notes.md` records
the CLEAR version and the command.
**Then read each plan as the person who must carry it out** and write what looks wrong into `docs/notes.md`; a fault
of order goes back to the rules, never to the linter.

### Task 18 — the private overlay
**Needs:** 16. **Files:** `attackharden/context.py`, `tests/test_context.py`, `tests/test_monotonic.py`,
`tests/fixtures/context/` (invented).
**Interfaces:** `context.folder(flag, environ) -> Path | None`; `context.read(path, library, screen) -> Pack`
(`.how`, `.window`, `.protected`, `.holders`, `.days`, `.block`); `context.lay(plan, pack, rules) -> plan` (pure;
adds `how`, `window`, `approver_holder`, raises gates, shortens periods, adds lock-out steps for a protected
target, adds `context`).
**Assert:** without a pack the bytes of every scenario plan equal those of task 17 (hashes stored in the test); the
flag wins over the variable; only the top level and `harden/` are opened (a file elsewhere with a fault is never
read; a link is not followed); `binding.toml` that is not TOML, too large or too deep is left out with a note and
the plan is the plain one; `how` with a pipe into an interpreter is withheld; `how` that weakens a defence is kept
and the step is `two-person`; a `[[protected]]` target makes its measure a lock-out measure; a period of 30 is
refused and of 7 used; a key `gate`, `status`, `action_effect`, `reversible`, `skip` or `default` refuses that item
and changes nothing; `lint.problems(with_pack, plain=plain)` is empty for a seeded set of 200 random packs; a
catalogue and `describe` never read the folder; a plan made with a pack has `context.pack_sha256` and no path.

### Task 19 — `plan` and `lint` over MCP, and the contract again
**Needs:** 17, 18. **Files:** `mcp.py`, `describe.py`, `tests/test_mcp_plan.py`, `tests/contract_shapes.json`.
**Assert:** `harden_plan` with the fixture as `plan` returns `structuredContent` equal to the command's JSON,
`private: true`; an incomplete plan is not `isError` and says `incomplete` in `notes`; a refused one is `isError`
with the lines; `harden_lint` likewise; neither takes a folder, a person's name or an answer to a decision; the
pack comes from the server's environment only; `describe` lists `harden-plan/1` (private, its hash rule, its maps),
the plan commands with examples, the vocabularies of roles, phases, classes and answers, and `context`;
`test_shapes_only_grow` passes after the shapes file is written again.

### Task 20 — fuzz, with an oracle that shares nothing `[REVIEW]`
**Needs:** 17 (for `randomhandover`), nothing for `oracle.py` but `design.md`. **Files:**
`tests/randomhandover.py`, `tests/oracle.py`, `tests/test_fuzz_plan.py`, `tests/test_oracle_independent.py`.
**Interfaces:** `randomhandover.made(seed) -> bytes` (a `clear-plan/1`-shaped document: 0 to 12 temporary steps, 0
to 20 mitigations real and invented, labels valid, missing and unknown, hostile texts, duplicates, colliding IDs,
wrong types at every level); `oracle.objections(plan, clear_plan) -> list[str]`.
**Assert:** `oracle.py` imports only `json` and `re`, nothing of `attackharden`; it restates, by reachability over
`steps[].after` alone: H01 (no changing step without `decision:input` before it), H04, H05, H08, H09, H10, H13
(every temporary ID of the input has a row and a decision), H15 (a lift is `two-person` and its decision's default
is "keep in force"), H16, H22. For `HARDEN_FUZZ` seeds (default 300; the review runs 20,000): no exception; the
exit is 0 or 3, or 2 only where `intake.parse` refuses; `lint.problems` is empty or wholly listed; the oracle has
no objection; a second build gives the same bytes. Each oracle rule is itself shown to fire on one hand-made wrong
plan.
**Review asks:** a seed, or a hand-made input, on which planner, linter and oracle are all satisfied and a person
reading design 3.2 is not.

### Task 21 — the documents, and the gate before anything is called usable
**Needs:** 19, 20. **Files:** `README.md`, `docs/contract.md` (the family's, unchanged), `docs/context.md` (CLEAR's
text with HARDEN's table of design 7), `docs/testing.md`, `docs/notes.md`.
**Assert:** `test_docs.py`: every command and flag the README names exists in `describe`; every rule H01 to H24 and
invariant I01 to I31 of `design.md` is named in `order.toml` or `lint.py` and the reverse; the README's first lines
say what is not yet to be trusted (every measure is `skeleton`; no plan has been carried out; the order has passed
N reviews). **Then one full adversarial round** over the whole slice by three reviewers with different briefs
(order, hostile input, privacy and determinism). The slice is called usable only when a round ends with nothing
that changes a served plan.

**Gate status (2026-12-07):** the documents and `tests/test_docs.py` are done and pass; the fuzz found two
disagreements and both are fixed (`docs/notes.md`). The full adversarial round by three reviewers has NOT been held, so
the slice is NOT called usable; the README says so in its first lines. This line is changed only by a round that ends
with nothing that changes a served plan.

---

## Order, and what can run side by side

```
1 ─ 2 ─ 3 ─ 4 ─ 5 ─ 6 ─ 7 ─ 8 ─ 9[R]                      stage A, ships first
1 ───────────────── 12[R]                                  the linter: from task 1 on, beside stage A
            4, 5 ─ 10 ─ 11[R] ─ 13 ─ 14 ─ 15 ─ 16[R] ─ 17 ─ 19 ─ 21
                                               16 ─ 18 ──┘
                                               17 ─ 20[R] ─┘
```

Twenty-one tasks. Four need an adversarial review before the next starts on them (9, 11, 12, 16), one more before
the slice is called usable (20), and task 21 ends with the full round. Task 12 has no dependency on the planner by
design and should be given to a different agent than tasks 13 to 16.

## Not in this plan (design section 12)

Telemetry items and Deploy from HUNT's `gaps`; the binding's `state` and exceptions; neighbouring techniques;
drafted content and model drafting; `harden-outcome/1`, the ledger, `next`, `diff`; ASSESS check IDs and `tested`;
route analysis. Each is a later slice with its own design.
