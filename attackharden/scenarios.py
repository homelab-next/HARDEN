"""The shipped scenarios (design 9): an invented incident as a response plan, what its hardening plan must hold, and the
changes to a served plan that the linter must refuse.

`data/scenarios/<name>/` has `clear-plan.json` (the input) and `expect.toml`. `run` plans the input as the command does
and returns what failed, one line each: the plan against `expect`, the linter clean, the same bytes a second time and
for three shuffles of every list of the input, and every `[[mutation]]` refused with the invariant it names first.
`mutate` makes one change to a plan; it is also how a test makes a plan the linter must refuse.
"""

import hashlib
import json
import re
import tomllib

from . import contract, danger, intake, plan, render, rules, serve
from .graph import Cycle, Graph
from .model import BadInput

OPS = ("drop-edge", "reverse-edge", "drop-step", "move-before", "add-step", "drop-row", "set", "stale-hash")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,60}")
CAP = 20_000_000
SHUFFLES = 3
LISTS = ("steps", "decisions", "edges", "incomplete", "normalize", "measures", "if_confirmed", "not_planned", "stop")
# a list of the plan, and the key that names its rows
KEYS = {"steps": "id", "decisions": "id", "normalize": "subject", "incomplete": "target", "measures": "mitigation",
        "not_planned": "mitigation", "if_confirmed": "mitigation"}


def _clone(value):
    """A copy that shares nothing with the original (a plan is JSON)."""
    return json.loads(json.dumps(value))


def folder(library):
    return library.data_dir / "scenarios"


def names(library):
    """The scenarios the data folder holds, sorted."""
    base = folder(library)
    if not base.is_dir() or base.is_symlink():
        return []
    return sorted(p.name for p in base.iterdir() if p.is_dir() and not p.is_symlink() and NAME.fullmatch(p.name))


def load(library, name):
    """(the bytes of the response plan, the expectations as parsed). Raises BadInput."""
    if not NAME.fullmatch(name):
        raise BadInput("no scenario has that name")
    base = folder(library) / name
    try:
        raw = (base / "clear-plan.json").read_bytes()[:CAP + 1]
        expect = tomllib.loads((base / "expect.toml").read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        raise BadInput("the scenario's files cannot be read") from None
    if len(raw) > CAP:
        raise BadInput("the scenario's response plan is too large")
    return raw, expect


# ---------------------------------------------------------------- one change to a plan

def _rewire(document):
    """The steps' `after` from the edges, and their waves again where the edges are acyclic. A mutation changes the
    graph and nothing else: the plan still says the same in both places, so the invariant that is meant to fire is the
    one that does."""
    before = {}
    for e in document["edges"]:
        before.setdefault(e["to"], set()).add(e["from"])
    for s in document["steps"]:
        s["after"] = sorted(before.get(s["id"], ()))
    graph = Graph()
    for n in [s["id"] for s in document["steps"]] + [d["id"] for d in document["decisions"]]:
        graph.add(n)
    for e in document["edges"]:
        graph.edge(e["from"], e["to"], e["kind"], e["rule"], e["why"])
    try:
        waves = graph.waves()
    except Cycle:
        return
    for s in document["steps"]:
        s["wave"] = waves[s["id"]]


def _scrub(document, number):
    """Every mention of a node that is gone. What came before it now comes before what came after it, so that the one
    thing that is missing is the node and not the order of everything around it."""
    into = [e for e in document["edges"] if e["to"] == number]
    out = [e for e in document["edges"] if e["from"] == number]
    document["edges"] = [e for e in document["edges"] if number not in (e["from"], e["to"])]
    have = {(e["from"], e["to"]) for e in document["edges"]}
    for earlier in into:
        for later in out:
            if (earlier["from"], later["to"]) not in have and earlier["from"] != later["to"]:
                document["edges"].append({**later, "from": earlier["from"]})
                have.add((earlier["from"], later["to"]))
    for d in document["decisions"]:
        d["informed_by"] = [x for x in d["informed_by"] if x != number]
        d["blocks"] = [x for x in d["blocks"] if x != number]
        for o in d["options"]:
            o["unblocks"] = [x for x in o["unblocks"] if x != number]
    for m in document["measures"]:
        m["steps"] = [x for x in m["steps"] if x != number]


def _find(rows, key, value):
    for row in rows:
        if isinstance(row, dict) and row.get(key) == value:
            return row
    raise KeyError(f"no row with {key} = {value!r}")


def _walk(node, path):
    """The container and the last segment of a path of keys, positions and {key = value} selectors."""
    for segment in path[:-1]:
        if isinstance(segment, dict):
            (key, value), = segment.items()
            node = _find(node, key, value)
        else:
            node = node[segment]
    return node, path[-1]


def mutate(document, row):
    """A copy of the plan with one change, sealed again unless `op` is `stale-hash`. `row` is a `[[mutation]]` of
    `expect.toml`: `op` is one of drop-edge, reverse-edge, drop-step, move-before, add-step, drop-row, set, stale-hash.

    drop-edge, reverse-edge  `from`, `to`
    drop-step                `step`: the step and every edge and mention of it
    move-before              `step`, `before`, optional `after` (what the step still waits for): the step no longer waits
                             for `before` or what follows it, and `before` waits for the step
    add-step                 `like`, `id`, optional `after` (its predecessors, else those of `like`) and `set` (fields):
                             a copy of a step; its ID may be one that is there (a second step with one ID)
    drop-row                 `list`, `value` (and `key`, default the list's own): a row of a list; a decision or a step
                             goes with its edges
    set, stale-hash          `path`, `value`: a field; stale-hash leaves the plan's own hash as it was
    """
    op = row.get("op")
    if op not in OPS:
        raise ValueError(f"no mutation {str(op)[:30]!r}")
    found = _clone(document)
    steps = {s["id"]: s for s in found["steps"]}
    if op in ("drop-edge", "reverse-edge"):
        a, b = row["from"], row["to"]
        if not any(e["from"] == a and e["to"] == b for e in found["edges"]):
            raise ValueError(f"no edge {a} -> {b}")
        if op == "drop-edge":
            found["edges"] = [e for e in found["edges"] if (e["from"], e["to"]) != (a, b)]
        else:
            for e in found["edges"]:
                if (e["from"], e["to"]) == (a, b):
                    e["from"], e["to"] = b, a
        _rewire(found)
    elif op == "drop-step" or (op == "drop-row" and row.get("list") == "steps"):
        number = row["step"] if op == "drop-step" else row["value"]
        if number not in steps:
            raise ValueError(f"no step {number}")
        found["steps"] = [s for s in found["steps"] if s["id"] != number]
        _scrub(found, number)
        _rewire(found)
    elif op == "move-before":
        step, before = row["step"], row["before"]
        if step not in steps or before not in steps:
            raise ValueError("move-before names a step that is not there")
        later = reach(found)
        # nothing that follows `before` (or is it) holds the step back any longer, and `before` now waits for the step
        found["edges"] = [e for e in found["edges"] if not (e["to"] == step and (e["from"] == before
                                                                                   or before in later.get(e["from"], ())))]
        found["edges"].append({"from": step, "to": before, "kind": "rule", "rule": "H10",
                               "why": "H10: moved ahead of the step it must follow."})
        for earlier in row.get("after", ()):
            found["edges"].append({"from": earlier, "to": step, "kind": "rule", "rule": "H02",
                                   "why": "H02: the step still waits for what the mutation names."})
        _rewire(found)
    elif op == "add-step":
        like, number = row["like"], row["id"]
        if like not in steps:
            raise ValueError("add-step needs a step to copy")
        added = {**_clone(steps[like]), "id": number, **row.get("set", {})}
        found["steps"].append(added)
        for e in [] if "after" in row else [e for e in found["edges"] if e["to"] == like]:
            found["edges"].append({**e, "to": number})
        for earlier in row.get("after", ()):
            found["edges"].append({"from": earlier, "to": number, "kind": "rule", "rule": "H10",
                                   "why": "H10: placed after the step it follows."})
        _rewire(found)
    elif op == "drop-row":
        name, key = row["list"], row.get("key") or KEYS.get(row["list"])
        rows = found[name]
        index = next((i for i, r in enumerate(rows) if isinstance(r, dict) and r.get(key) == row["value"]), None)
        if index is None:
            raise ValueError(f"no row of {name} has {key} = {row['value']!r}")
        del rows[index]
        if name == "decisions":
            _scrub(found, row["value"])
            _rewire(found)
    else:
        parent, last = _walk(found, row["path"])
        parent[last] = row["value"]
    return found if op == "stale-hash" else plan.seal(found)


# ---------------------------------------------------------------- a scenario against its expectations

def reach(document):
    """{node: the set of nodes that come before it}, from the edges alone."""
    before = {}
    for e in document["edges"]:
        before.setdefault(e["to"], set()).add(e["from"])
    found = {}
    for node in [s["id"] for s in document["steps"]] + [d["id"] for d in document["decisions"]]:
        seen, stack = set(), [node]
        while stack:
            for earlier in before.get(stack.pop(), ()):
                if earlier not in seen:
                    seen.add(earlier)
                    stack.append(earlier)
        found[node] = seen
    return found


def _mixed(raw, seed):
    """The response plan with every list in another order (by a digest that depends on the seed, so each seed gives one
    order, the same on every run) and its hash made again."""
    document = json.loads(raw)

    def key(item):
        return hashlib.sha256(f"{seed}:{json.dumps(item, sort_keys=True)}".encode("utf-8")).digest()

    def mix(value):
        if isinstance(value, list):
            for inner in value:
                mix(inner)
            value.sort(key=key)
        elif isinstance(value, dict):
            for inner in value.values():
                mix(inner)
    mix(document)
    document.pop("sha256", None)
    document["sha256"] = contract.sha256(document)
    return json.dumps(document).encode("utf-8")


def same(found):
    """A plan with what depends on the bytes of the input's order, and not on its content, left out."""
    handover = found["handover"]
    if "hardening_handback" in handover:
        handover = {**handover, "hardening_handback": {**handover["hardening_handback"], "clear_plan_sha256": ""}}
    return contract.canonical({**found, "sha256": "", "handover": handover,
                               "input": {**found["input"], "clear_plan_sha256": ""}})


def _meets(expect, made, text):
    """What the plan lacks of `expect`, one line each."""
    out = []
    ids = {s["id"] for s in made["steps"]} | {d["id"] for d in made["decisions"]}
    steps = {s["id"]: s for s in made["steps"]}
    before = reach(made)
    out += [f"include: {n} is not in the plan" for n in expect.get("include", ()) if n not in ids]
    out += [f"exclude: {n} is in the plan" for n in expect.get("exclude", ()) if n in ids]
    for a, b in expect.get("before", ()):
        if a not in before.get(b, ()):
            out.append(f"before: {a} does not come before {b}")
    for a, b in expect.get("unordered", ()):
        if a not in ids or b not in ids or a in before.get(b, ()) or b in before.get(a, ()):
            out.append(f"unordered: {a} and {b} are ordered, or one is not there")
    for n in expect.get("decisions", ()):
        if n not in {d["id"] for d in made["decisions"]}:
            out.append(f"decisions: {n} is not in the plan")
    for n, gate in expect.get("gates", {}).items():
        if n not in steps or steps[n]["gate"] != gate:
            out.append(f"gates: {n} is not {gate}")
    rows = {r["subject"]: r for r in made["normalize"]}
    for n, want in expect.get("normalize", {}).items():
        row = rows.get(n)
        if row is None:
            out.append(f"normalize: {n} has no row")
        else:
            out += [f"normalize: {n} has {key} {row.get(key)!r}, not {value!r}" for key, value in want.items()
                    if row.get(key) != value]
    out += [f"not_planned: {n} is not listed" for n in expect.get("not_planned", ())
            if n not in {r["mitigation"] for r in made["not_planned"]}]
    out += [f"incomplete: {n} has no row" for n in expect.get("incomplete", ())
            if n not in {r["target"] for r in made["incomplete"]}]
    for n in expect.get("measures", ()):
        if n not in {m["mitigation"] for m in made["measures"]}:
            out.append(f"measures: {n} is not planned")
    for n in expect.get("measures_absent", ()):
        if n in {m["mitigation"] for m in made["measures"]}:
            out.append(f"measures_absent: {n} is planned")
    for needle in expect.get("withheld", ()):
        for form, shown in (("Markdown", text), ("JSON", json.dumps(made, ensure_ascii=False))):
            if needle in shown:
                out.append(f"withheld: a planted text shows in the {form}")
    if expect.get("withheld") and json.dumps(made).count("[withheld:") < len(expect["withheld"]):
        out.append("withheld: fewer texts are withheld than were planted")
    for key, want in expect.get("said", {}).items():
        if want not in " ".join(str(d.get("question", "")) for d in made["decisions"] if d["id"] == key):
            out.append(f"said: {key} does not say {want!r}")
    return out


def _refused(row, document, parsed, library, known=()):
    """None where the linter refuses the mutated plan with the invariant it names first, else what went wrong. A line
    the served plan already had (an incomplete plan's Missing lines) is not the mutation's."""
    try:
        changed = mutate(document, row)
    except (KeyError, IndexError, TypeError, ValueError) as error:
        return f"the mutation cannot be made ({type(error).__name__})"
    lines, verdict, _ = serve.check(changed, parsed, library, plain=document)
    lines = [line for line in lines if line not in known]
    if not lines or verdict != "refused":
        return "the linter does not refuse it"
    if not lines[0].startswith(row["expect"]):
        return f"the first line is not {row['expect']}: {lines[0][:100]}"
    return None


def run(library, rule_set, screen, name):
    """What failed in one scenario, one line each; an empty list is a pass."""
    try:
        raw, expect = load(library, name)
    except BadInput as error:
        return [f"{name}: {error}"]
    failed = []
    kw = {"as_of": expect.get("as_of"), "min_status": expect.get("min_status", "drafted")}

    def made(source):
        return serve.build(source, library, rule_set, screen, **kw)

    found, lines, code = made(raw)
    if code != expect.get("exit", 0):
        failed.append(f"exit {code}, not {expect.get('exit', 0)}: {' | '.join(lines)[:300]}")
    if found is None:
        return [f"{name}: {line}" for line in failed]
    failed += _meets(expect, found, render.markdown(found))
    parsed = intake.parse(raw)
    known, verdict, _ = serve.check(found, parsed, library, plain=found)
    if verdict == "refused":
        failed.append("the linter refuses the served plan")
    if render.dumps(made(raw)[0]) != render.dumps(found):
        failed.append("a second run gives other bytes")
    for seed in range(SHUFFLES if expect.get("shuffle", True) else 0):
        other = made(_mixed(raw, seed))[0]
        if other is None or same(other) != same(found):
            failed.append(f"the lists of the input in another order (shuffle {seed}) give another plan")
    for i, row in enumerate(expect.get("mutation", ())):
        what = _refused(row, found, parsed, library, known)
        if what:
            failed.append(f"mutation {i + 1} ({row.get('op')} {str(row.get('expect'))[:8]}): {what}")
    return [f"{name}: {line}" for line in failed]


def run_all(library):
    """{name: what failed} for every scenario of the data folder."""
    loaded, screen = rules.load(library.data_dir), danger.load(library.data_dir)
    return {n: run(library, loaded, screen, n) for n in names(library)}
