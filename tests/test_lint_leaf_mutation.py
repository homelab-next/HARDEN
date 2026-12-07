"""Leaf mutation of the linter (I31): every value of every stored scenario plan is changed, one at a time, and the plan
is linted `--from` its input. The plan is a plain plan (no `context` block), so every change is refused: the only line
that may differ is the plan's own hash, which the change reseals. Where a plan holds a `context` block, only the
paths of the design's allow-list ("What a pack may add") may lint clean.

By default the paths are sampled (one seeded instance of each path shape, about 2,500 changes); HARDEN_FUZZ=1 runs every path, and
HARDEN_FUZZ_SEED changes the sample."""
import copy
import json
import os
import random
import re
import tomllib
import unittest

from attackharden import lint
from attackharden.library import DATA, Library

from . import lintplans as P
from .support import REPO, run

LIBRARY = Library(DATA)
CLASSES = tomllib.loads(LIBRARY.rules["classes.toml"].decode("utf-8"))
MITIGATIONS = set(LIBRARY.ids())
SCENARIOS = sorted(p.name for p in (DATA / "scenarios").iterdir() if (p / "clear-plan.json").is_file())
PACKED = ('leaked-cloud-key', 'phished-workstation', 'ransomware-in-progress')
FULL = bool(os.environ.get("HARDEN_FUZZ"))
SEED = int(os.environ.get("HARDEN_FUZZ_SEED", "1"))
PER_SHAPE = 10 ** 9 if FULL else 1
# the fixture pack of the planner's own tests: how, window, holders and a shorter period
PACK = REPO / "tests" / "fixtures" / "context" / "good"
# what a pack may add (design 7): paths, with every list index written #; `classes`, `because` and `labels_defaulted`
# are not on it (no pack adds to them), so every change of them, order included, is swept as refused
ALLOWED = (r"/context(/.*)?", r"/sha256", r"/steps/#/(how|window|approver_holder)",
           r"/normalize/#/(due_in_days|due|period_why|overdue)", r"/decisions/#/due")
_ALLOWED = [re.compile(x + "$") for x in ALLOWED]


def shape(path):
    return "/" + "/".join("#" if isinstance(k, int) else k for k in path)


def allowed(path):
    return any(r.match(shape(path)) for r in _ALLOWED)


def paths(doc, here=()):
    """Every path of the document: leaves and containers (the empty path excluded)."""
    if isinstance(doc, dict):
        for k, v in doc.items():
            yield here + (k,)
            yield from paths(v, here + (k,))
    elif isinstance(doc, list):
        for i, v in enumerate(doc):
            yield here + (i,)
            yield from paths(v, here + (i,))


def get(doc, path):
    for k in path:
        doc = doc[k]
    return doc


def mutations(doc, path):
    """The documents with the value at `path` changed in each way that suits its type."""
    value = get(doc, path)
    outs = []

    def put(new, remove=False):
        d = copy.deepcopy(doc)
        parent = get(d, path[:-1])
        if remove:
            del parent[path[-1]]
        else:
            parent[path[-1]] = new
        outs.append(("%s %s" % ("remove" if remove else "set", shape(path)), d))

    if isinstance(value, bool):
        put(not value)
    elif isinstance(value, int):
        put(value + 1)
    elif isinstance(value, str):
        put(value + " Rewritten.")
        put("Rewritten.")
    elif value is None:
        put("Rewritten.")
    elif isinstance(value, list):
        d = copy.deepcopy(doc)
        get(d, path).append(copy.deepcopy(value[-1]) if value else "Rewritten.")
        outs.append(("append " + shape(path), d))
        if value:
            d = copy.deepcopy(doc)
            get(d, path).pop(0)
            outs.append(("drop first of " + shape(path), d))
    elif isinstance(value, dict):
        d = copy.deepcopy(doc)
        get(d, path)["extra"] = "Rewritten."
        outs.append(("add key to " + shape(path), d))
    if isinstance(path[-1], str):
        put(None, remove=True)
    return outs


def plan_of(name, *extra):
    raw = DATA / "scenarios" / name / "clear-plan.json"
    expect = tomllib.loads((DATA / "scenarios" / name / "expect.toml").read_text(encoding="utf-8"))
    args = ["plan", "--from", str(raw), "--format", "json", *extra]
    if expect.get("as_of"):
        args += ["--as-of", expect["as_of"]]
    code, out, err = run(*args)
    if code not in (0, 3):
        return None, None
    return json.loads(raw.read_text(encoding="utf-8")), json.loads(out)


def lines(plan, clear, plain):
    return [str(x) for x in lint.problems(plan, clear_plan=clear, mitigations=MITIGATIONS, classes=CLASSES, plain=plain)]


def resealed(doc):
    doc.pop("sha256", None)
    return P.seal(doc)


class LeafMutation(unittest.TestCase):
    maxDiff = None

    def sweep(self, name, plan, clear, plain, only_allowed):
        base = set(lines(plan, clear, plain))
        rng = random.Random("%s/%s/%d" % (name, only_allowed, SEED))
        by_shape = {}
        for path in paths(plan):
            by_shape.setdefault(shape(path), []).append(path)
        gaps, tried = [], 0
        for key in sorted(by_shape):
            chosen = by_shape[key]
            if len(chosen) > PER_SHAPE:
                chosen = rng.sample(chosen, PER_SHAPE)
            for path in chosen:
                if only_allowed and allowed(path):
                    continue
                for label, doc in mutations(plan, path):
                    tried += 1
                    if not set(lines(resealed(doc), clear, plain)) - base:
                        gaps.append(label)
        return tried, gaps

    def test_every_value_of_a_plain_plan_is_held(self):
        total = 0
        for name in SCENARIOS:
            clear, plan = plan_of(name)
            self.assertNotIn("context", plan)
            tried, gaps = self.sweep(name, plan, clear, plan, only_allowed=False)
            total += tried
            gaps = [g for g in gaps if g != "set /sha256" and not g.endswith("/sha256")]
            self.assertEqual(gaps, [], name)
        self.assertGreater(total, 300)

    def test_only_what_a_pack_may_add_is_free_in_a_plan_with_a_pack(self):
        total = 0
        for name in SCENARIOS if FULL else PACKED:
            clear, plain = plan_of(name)
            _, packed = plan_of(name, "--context", str(PACK))
            if packed is None:  # the planner turns a pack away from a plan with nothing to plan
                continue
            self.assertEqual(set(lines(packed, clear, plain)), set(lines(plain, clear, plain)), name)
            tried, gaps = self.sweep(name, packed, clear, plain, only_allowed=True)
            total += tried
            self.assertEqual(gaps, [], name)
        self.assertGreater(total, 300)


if __name__ == "__main__":
    unittest.main()
