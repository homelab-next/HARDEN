"""Serving a plan (design 5): nothing is served that the linter has not been run on.

`build` reads the input, plans, and lints. A plan with nothing wrong is served (exit 0). Where the only lines are
`Missing` ones (no step anywhere does what is asked), the plan gets a decision that stops what waits and a row under
`incomplete[]`, is linted again, and is served incomplete (exit 3): only waiting is added, no step is taken out and no
edge is dropped. A line of any other kind, or one left after that, refuses the plan (exit 1) and the lines are the
whole answer. A plan the planner could not make at all is a refusal too. Nothing is ever silently refused.
"""

import re
import tomllib

from . import context as overlay
from . import intake, lint, plan
from .graph import Cycle, Graph
from .model import STATUSES, STOP, BadInput

# the subjects whose review records the caller has authenticated: none in this slice, a record being a claim in a file
AUTHENTICATED = frozenset()
NOT_LISTED = re.compile(r"I28 .*(not listed under incomplete|named neither in lacks nor in also)")


def _classes(library):
    """The classes table as the linter wants it: the parsed file, from the folder the plan is made over."""
    raw = library.rules.get("classes.toml")
    try:
        return tomllib.loads(raw.decode("utf-8")) if raw else None
    except (ValueError, RecursionError):
        return None


def check(document, parsed, library, plain=None):
    """(the lines as text, clean | incomplete | refused, the lines as the linter made them). `plain` is the plan made
    without a pack, which a plan with a pack is held against (I31)."""
    statuses = {m: plan.status_of(library, m)[0] for m in library.ids()}
    lines = sorted(lint.problems(document, clear_plan=parsed, mitigations=set(library.ids()), classes=_classes(library),
                                 plain=plain, statuses=statuses, authenticated=AUTHENTICATED,
                                 rules_sha256=library.rules_sha256), key=str)
    return [str(line) for line in lines], lint.verdict(lines), lines


def _waiting(document, missing):
    """The plan with `decision:unhandled:<target>` for each Missing, after the input and before what waits and before
    the hand-over, and a row under `incomplete[]`. Raises Cycle."""
    decisions = {d["id"]: d for d in document["decisions"]}
    edges = {(e["from"], e["to"]): e for e in document["edges"]}
    rows = {r["target"]: {**r, "also": list(r.get("also", []))} for r in document["incomplete"]}
    ids = {s["id"] for s in document["steps"]}
    root = "decision:input" if "decision:input" in decisions else None
    why = next((e["why"] for e in document["edges"] if e["rule"] == "H21"), None) or "H21: a mitigation or a measure the plan could not handle is not dropped."
    for found in sorted(missing, key=lambda m: (m.target, m.lacks, tuple(m.waits))):
        number = f"decision:unhandled:{found.target}"
        waits = sorted({w for w in found.waits if w in ids} | {plan.HANDOVER} & ids)
        if number not in decisions:
            decisions[number] = {
                "id": number, "question": plan.QUESTIONS["unhandled"], "decider": "incident-lead",
                "options": [{"answer": "proceed", "means": plan.ANSWERS["proceed"], "unblocks": waits},
                            {"answer": STOP, "means": plan.ANSWERS[STOP], "unblocks": []}],
                "informed_by": [], "default": STOP, "blocks": waits, "due": None}
        else:
            decisions[number]["blocks"] = sorted(set(decisions[number]["blocks"]) | set(waits))
        sources = [(root, number)] if root else []
        for later in waits:
            sources.append((number, later))
        for a, b in sources:
            edges.setdefault((a, b), {"from": a, "to": b, "kind": "decision" if a.startswith("decision:") else "rule",
                                      "rule": "H21", "why": why})
        row = rows.setdefault(found.target, {"target": found.target, "decision": number, "lacks": found.lacks, "also": []})
        if found.lacks != row["lacks"] and found.lacks not in row["also"]:
            row["also"] = sorted([*row["also"], found.lacks])      # the reader's own words are never changed
    graph = Graph()
    for number in sorted(ids | set(decisions)):
        graph.add(number)
    for (a, b), e in sorted(edges.items()):
        graph.edge(a, b, e["kind"], e["rule"], e["why"])
    waves = graph.waves()
    after = {n: [] for n in ids}
    for a, b in edges:
        if b in after:
            after[b].append(a)
    steps = [{**s, "wave": waves[s["id"]], "after": sorted(after[s["id"]])} for s in document["steps"]]
    phases = ("coordinate", "normalize", "prepare", "pilot", "rollout", "verify", "record", "handover")
    steps.sort(key=lambda s: (s["wave"], phases.index(s["phase"]), s["id"]))
    return plan.seal({**document, "steps": steps, "decisions": [decisions[k] for k in sorted(decisions)],
                      "edges": sorted(edges.values(), key=lambda e: (e["from"], e["to"])),
                      "incomplete": [rows[k] for k in sorted(rows)]})


def build(raw, library, rules, screen, *, as_of=None, min_status="drafted", mitigations=(), context=None):
    """(the plan or None, the lines, the exit code): 0 a whole plan; 3 an incomplete plan; 1 a refusal, with no plan;
    2 input that cannot be read. `raw` is the bytes of the response plan, or None. Raises ValueError for a minimum
    status that is no status word. `context` is a context.Pack: the plan is made without it and served as it is where
    that fails; with it the pack is laid over the plan and the result is checked, and held against the plan without it
    (I31), before it is served. A pack's plan that fails is a refusal, never the plain plan under another name."""
    served, lines, code = _serve(raw, library, rules, screen, as_of=as_of, min_status=min_status,
                                 mitigations=mitigations)
    if context is None or served is None:
        return served, lines, code
    try:
        laid = overlay.lay(served, context, rules)
    except Cycle as error:
        return None, [f"the order of the plan with the context could not be made: {error}"], 1
    found, verdict, _ = check(laid, intake.parse(raw) if raw is not None else None, library, plain=served)
    if verdict == "refused" or (verdict == "incomplete" and not laid["incomplete"]):
        return None, found, 1
    return laid, found, code


def lint_plan(document, raw, library, rules, screen, *, as_of=None, min_status="drafted"):
    """(the lines as text, clean | incomplete | refused, the lines) of a plan, held against the response plan `raw` it
    was made from where that is given. The plain plan that the plan is held against is made here again from `raw`, with
    the caller's `as_of` (none where the caller gives none) and `min_status` (the default one unless the caller says),
    never with what the plan itself says of its date, its minimum status or a `context` block (I31). Raises ValueError
    for a minimum status that is no status word."""
    if min_status not in STATUSES:
        raise ValueError(f"unknown status {str(min_status)[:30]!r}; valid: {', '.join(STATUSES)}")
    parsed = intake.parse(raw) if raw is not None else None
    plain = None
    if isinstance(document, dict) and raw is not None:
        kept = dict(as_of=as_of, min_status=min_status)
        plain = _serve(raw, library, rules, screen, mitigations=(), **kept)[0]
        measures = document.get("measures")
        if plain is not None and isinstance(measures, list):       # a measure planned by hand has no row in the input
            have = {m.get("mitigation") for m in plain["measures"]}
            by_hand = sorted({m["mitigation"] for m in measures if isinstance(m, dict) and isinstance(m.get("mitigation"), str)
                              and m["mitigation"] in library.ids() and m["mitigation"] not in have})
            if by_hand:
                plain = _serve(raw, library, rules, screen, mitigations=by_hand, **kept)[0]
    return check(document, parsed, library, plain=plain)


def _serve(raw, library, rules, screen, *, as_of, min_status, mitigations):
    """build without a pack."""
    try:
        parsed = intake.parse(raw) if raw is not None else None
    except BadInput as error:
        return None, [str(error)], 2
    found = intake.read(parsed, library, rules, screen, as_of=as_of)
    mitigations = tuple(sorted({intake.mitigation_id(m) or intake.subject(m, library, rules, screen) for m in mitigations}))
    try:
        made = plan.build(found, library, rules, as_of=as_of, min_status=min_status, mitigations=mitigations)
    except ValueError:
        raise
    except Cycle as error:
        return None, [f"the order of the plan could not be made: {error}"], 1
    except Exception as error:
        return None, [f"the plan could not be made ({type(error).__name__})"], 1
    lines, verdict, raw = check(made, parsed, library, plain=made)
    missing = [line for line in raw if isinstance(line, lint.Missing)]
    if verdict == "refused" and missing:
        others = [line for line in raw if not isinstance(line, lint.Missing) and not NOT_LISTED.match(line)]
        if not others:
            try:
                made = _waiting(made, missing)
            except Cycle as error:
                return None, [*lines, f"the added decisions could not be placed: {error}"], 1
            lines, verdict, raw = check(made, parsed, library, plain=made)
    if verdict == "refused" or (verdict == "incomplete" and not made["incomplete"]):
        return None, lines, 1
    if made["incomplete"]:
        return made, lines, 3
    return (made, lines, 0) if verdict == "clean" else (None, lines, 1)
