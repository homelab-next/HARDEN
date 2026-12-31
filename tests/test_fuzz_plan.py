"""Fuzz: hostile and odd hand-overs through the command, each served plan checked by an oracle that shares nothing.

HARDEN_FUZZ=N sets the count (default 150; the review runs more); HARDEN_FUZZ_START=K starts at seed K, so a large
run can be split into shards. Each input is planned three times in fresh processes (the input, the input again under
another hash seed, time zone and locale, and the input with every list shuffled); the exit is 0 or 3 for every input
made by `randomhandover.made`, 2 only for `randomhandover.bad`, never 1 and never a traceback; the oracle has no
objection; the same input gives the same bytes; a shuffle changes nothing but what the design says depends on order.
"""
import json
import os
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor

from tests import oracle, randomhandover
from tests.support import REPO, release, skeleton_data, tmp

COUNT = int(os.environ.get("HARDEN_FUZZ", "150"))
START = int(os.environ.get("HARDEN_FUZZ_START", "0"))
WORK = tmp()


def tearDownModule():
    release(WORK)


# Disagreements already judged and written up in docs/notes.md: (name, predicate on (seed, kind, detail)).
KNOWN = []


def plan_of(path, as_of, env_extra=None, more=()):
    args = [sys.executable, "-B", "-m", "attackharden", "plan", "--from", str(path), "--format", "json", *more]
    if as_of:
        args += ["--as-of", as_of]
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO), **(env_extra or {})}
    env.pop("FAMILY_PRIVATE_DIR", None)
    done = subprocess.run(args, capture_output=True, env=env, cwd=str(WORK), timeout=300)
    return done.returncode, done.stdout, done.stderr.decode("utf-8", "replace")


def comparable(plan):
    """The plan without what the design says depends on the bytes or the order of the input."""
    plan = json.loads(json.dumps(plan))
    plan.pop("sha256", None)
    plan["input"].pop("clear_plan_sha256", None)
    plan.get("handover", {}).get("hardening_handback", {}).pop("clear_plan_sha256", None)
    return plan


def order_dependent(plan):
    """The design names rows by position (harden[3]), keeps the first 1,000 in input order, and for two different
    steps with one ID shows the content of one: a shuffle may change those, and only those."""
    for row in plan.get("incomplete", []):
        if str(row.get("target", "")).startswith(("harden[", "if_confirmed[")) or row.get("target") == "temporary":
            return True
        if "more than one different step" in str(row.get("lacks", "")):
            return True
    return any(row.get("target") == "" for row in plan.get("normalize", []))


def check_seed(seed):
    """Every disagreement of one seed, as (kind, detail)."""
    found = []
    raw = randomhandover.made(seed)
    as_of = randomhandover.as_of(seed)
    src = WORK / ("in-%d.json" % seed)
    shuf = WORK / ("shuf-%d.json" % seed)
    src.write_bytes(raw)
    shuf.write_bytes(randomhandover.shuffled(raw, seed))
    try:
        code, out, err = plan_of(src, as_of)
        if "Traceback" in err or code not in (0, 3):
            found.append(("exit", "exit %d: %s" % (code, (err or out[:300].decode("utf-8", "replace"))[:300])))
            return found
        plan = json.loads(out)
        if plan.get("schema") != "harden-plan/1":
            found.append(("shape", "schema %r" % (plan.get("schema"),)))
            return found
        if (code == 3) != bool(plan.get("incomplete")):
            found.append(("exit", "exit %d with %d incomplete rows" % (code, len(plan.get("incomplete", [])))))
        for line in oracle.objections(plan, json.loads(raw)):
            found.append(("oracle", line))
        code2, out2, _ = plan_of(src, as_of, {"PYTHONHASHSEED": str(seed + 17), "TZ": "Pacific/Auckland", "LC_ALL": "C"})
        if (code2, out2) != (code, out):
            found.append(("determinism", "two runs differ"))
        code3, out3, err3 = plan_of(shuf, as_of)
        if code3 not in (0, 3) or "Traceback" in err3:
            found.append(("exit", "shuffled input: exit %d: %s" % (code3, err3[:200])))
        elif not order_dependent(plan):
            if code3 != code:
                found.append(("shuffle", "exit %d, shuffled %d" % (code, code3)))
            elif comparable(json.loads(out3)) != comparable(plan):
                a, b = comparable(plan), comparable(json.loads(out3))
                keys = [k for k in a if a[k] != b.get(k)]
                found.append(("shuffle", "the shuffled input gives another plan in %s" % ",".join(keys)))
    finally:
        for f in (src, shuf):
            f.unlink(missing_ok=True)
    return found


class FuzzPlan(unittest.TestCase):
    def test_every_seed_is_served_whole_or_incomplete_and_agrees_with_the_oracle(self):
        seeds = range(START, START + COUNT)
        with ThreadPoolExecutor(max_workers=max(2, min(8, os.cpu_count() or 2))) as pool:
            results = list(pool.map(check_seed, seeds))
        unknown = []
        for seed, found in zip(seeds, results):
            for kind, detail in found:
                if not any(name and pred(seed, kind, detail) for name, pred in KNOWN):
                    unknown.append((seed, kind, detail))
        if unknown:
            shown = "\n".join("seed %d  %s: %s" % u for u in unknown[:25])
            self.fail("%d disagreements over %d seeds (HARDEN_FUZZ_START=%d):\n%s" % (len(unknown), COUNT, START, shown))

    def test_the_documents_are_json_with_the_schema_and_vary(self):
        sizes = set()
        for seed in range(60):
            doc = json.loads(randomhandover.made(seed))
            self.assertEqual(doc["schema"], "clear-plan/1")
            self.assertEqual(randomhandover.made(seed), randomhandover.made(seed))
            sizes.add(len(randomhandover.made(seed)))
        self.assertGreater(len(sizes), 40)

    def test_what_cannot_be_read_is_exit_2_and_said(self):
        for seed in range(7):
            raw, why = randomhandover.bad(seed)
            path = WORK / ("bad-%d.json" % seed)
            path.write_bytes(raw)
            try:
                code, out, err = plan_of(path, "2026-12-07")
            finally:
                path.unlink(missing_ok=True)
            self.assertEqual(code, 2, why)
            self.assertNotIn("Traceback", err, why)
            self.assertTrue(err.strip(), why)


# ---- each rule of the oracle fires on a hand-made wrong plan, and the linter refuses the same plan ----

def _step(action, target, **kw):
    s = {"id": "%s@%s" % (action, target), "action": action, "target": target, "title": "Invented title",
         "action_effect": "changes", "reversible": "yes", "approver": "incident-lead", "breaks": "Whatever used it.",
         "rollback": "Undo it.", "verify": "Check it.", "after": []}
    s.update(kw)
    return s


def hand_made_input():
    """One block that nothing lifts and two measures that cover it; one account that CLEAR lifts."""
    return {"schema": "clear-plan/1", "library": "clear", "version": "0.1.0", "as_of": "2026-12-01",
            "declaration": {"severity": "LOW"}, "record_confirmed": True,
            "handover": {"temporary": ["block-endpoint@device:fs-02", "disable-account@user:adm.kline"],
                         "temporary_with_no_lift": ["block-endpoint@device:fs-02"],
                         "harden": [{"mitigation": "M1018", "name": "n", "where": ["device:fs-02", "user:adm.kline"], "weakness": "w"},
                                    {"mitigation": "M1032", "name": "n", "where": ["device:fs-02"], "weakness": "w"}],
                         "if_confirmed": [{"mitigation": "M1017", "name": "n", "where": ["device:fs-02"], "weakness": "w"}]},
            "steps": [_step("block-endpoint", "device:fs-02"), _step("disable-account", "user:adm.kline"),
                      _step("enable-account", "user:adm.kline")]}


def _plan(doc, data, as_of="2026-12-07"):
    path = WORK / "hand.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    code, out, err = plan_of(path, as_of, more=("--data", str(data)))
    assert code in (0, 3), (code, err, out[:300])
    return json.loads(out)


def _orphan(plan, node):
    """`node` is no longer before anything."""
    for s in plan["steps"]:
        s["after"] = [a for a in s["after"] if a != node]
    plan["edges"] = [e for e in plan["edges"] if e["from"] != node]
    for d in plan["decisions"]:
        d["informed_by"] = [a for a in d["informed_by"] if a != node]


def _gate(step_id, gate):
    def go(plan):
        [s for s in plan["steps"] if s["id"] == step_id][0]["gate"] = gate
    return go


def _drop_row(plan):
    plan["normalize"] = plan["normalize"][1:]


def _add_edge(plan):
    row = [r for r in plan["normalize"] if r["clear_step"].startswith("block-endpoint")][0]
    plan["edges"].append({"from": "inventory@M1018", "to": row["decision"], "kind": "rule", "rule": "H14", "why": "x"})
    [d for d in plan["decisions"] if d["id"] == row["decision"]][0]["informed_by"].append("inventory@M1018")


def _two_lifts(plan):
    lift = [s for s in plan["steps"] if s["id"].startswith("lift@")][0]
    twin = dict(lift, id="lift@disable-account@user:adm.kline", subject="disable-account@user:adm.kline")
    plan["steps"].append(twin)


def _default_lift(plan):
    for d in plan["decisions"]:
        if d["id"].startswith("decision:normalize:"):
            d["default"] = "lift"


def _stray(plan):
    plan["steps"].append(dict([s for s in plan["steps"] if s["id"] == "inventory@M1018"][0], id="inventory@M1017", subject="M1017"))


def _unlist(plan):
    plan["measures"] = [m for m in plan["measures"] if m["mitigation"] != "M1032"]


def _severity(plan):
    plan["input"]["severity"] = "HIGH"
    _gate("adopt@block-endpoint@device:fs-02", "approve")(plan)


def _undated_clear(plan):
    plan["handover"]["clear"] = []


FIRES = [
    ("H01", lambda p: _orphan(p, "decision:input")),
    ("H02", lambda p: _orphan(p, "decision:scope")),
    ("H03", lambda p: _orphan(p, "decision:content:M1018")),
    ("H04", lambda p: _orphan(p, "inventory@M1018")),
    ("H05", lambda p: _orphan(p, "record-baseline@M1018")),
    ("H06", lambda p: _orphan(p, "notify-affected@M1018")),
    ("H07", lambda p: _orphan(p, "lockout-check@M1018")),
    ("H07", _gate("apply-pilot@M1018", "approve")),
    ("H08", lambda p: _orphan(p, "decision:rollout:M1018")),
    ("H08", lambda p: _orphan(p, "verify-pilot@M1018")),
    ("H09", lambda p: _orphan(p, "decision:irreversible:M1018")),
    ("H10", lambda p: _orphan(p, "apply-pilot@M1018")),
    ("H11", lambda p: _orphan(p, "verify-rollout@M1018")),
    ("H12", lambda p: _orphan(p, "verify-rollout@M1018")),
    ("H13", _drop_row),
    ("H14", _add_edge),
    ("H15", _gate("lift@block-endpoint@device:fs-02", "approve")),
    ("H15", _default_lift),
    ("H16", lambda p: _orphan(p, "verify-rollout@M1018")),
    ("H16", _undated_clear),
    ("H17", _two_lifts),
    ("H18", lambda p: _orphan(p, "lift@block-endpoint@device:fs-02")),
    ("H19", lambda p: _orphan(p, "verify-adopt@block-endpoint@device:fs-02")),
    ("H20", _stray),
    ("H21", _unlist),
    ("H22", lambda p: _orphan(p, "record-measure@M1018")),
    ("H23", _severity),
]


def with_hash(plan):
    import hashlib
    body = {k: v for k, v in plan.items() if k != "sha256"}
    plan["sha256"] = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    return plan


class OracleFires(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # over skeletons: H03 and H09 need the decisions of a measure with nothing written
        cls.data = skeleton_data()
        cls.addClassCleanup(release, cls.data.parent)
        cls.doc = hand_made_input()
        cls.plan = _plan(cls.doc, cls.data)

    def test_the_plan_made_from_the_hand_made_input_has_no_objection(self):
        self.assertEqual(oracle.objections(self.plan, self.doc), [])
        self.assertTrue(self.plan["normalize"] and any(s["id"].startswith("lift@") for s in self.plan["steps"]))

    def test_every_rule_fires_on_one_wrong_plan(self):
        for rule, wrong in FIRES:
            with self.subTest(rule=rule, wrong=getattr(wrong, "__name__", "orphan")):
                import copy
                plan = copy.deepcopy(self.plan)
                wrong(plan)
                lines = oracle.objections(plan, self.doc)
                self.assertTrue(any(line.startswith(rule + ":") for line in lines), lines[:6])

    def test_every_rule_from_h01_to_h23_has_a_case(self):
        self.assertEqual({r for r, _ in FIRES}, {"H%02d" % i for i in range(1, 24)})

    def test_the_linter_refuses_each_wrong_plan_with_exit_1_and_the_honest_one_is_not_refused(self):
        import copy
        src = WORK / "hand-input.json"
        src.write_text(json.dumps(self.doc), encoding="utf-8")
        path = WORK / "hand-plan.json"

        def lint(plan):
            path.write_text(json.dumps(with_hash(plan)), encoding="utf-8")
            done = subprocess.run([sys.executable, "-B", "-m", "attackharden", "lint", str(path), "--from", str(src), "--as-of", "2026-12-07",
                                   "--data", str(self.data)],
                                  capture_output=True, cwd=str(WORK), timeout=120,
                                  env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO)})
            return done.returncode
        self.assertIn(lint(copy.deepcopy(self.plan)), (0, 3))
        for rule, wrong in FIRES:
            plan = copy.deepcopy(self.plan)
            wrong(plan)
            self.assertEqual(lint(plan), 1, "%s %s" % (rule, getattr(wrong, "__name__", "orphan")))


# ---- disagreements found by this fuzz, judged from the design text, written up in docs/notes.md (Fuzz findings) ----
# Each test states what the design says; it is marked expectedFailure while the planner or linter still differs, so the
# suite stays green, and it fails loudly ("unexpected success") the day the fault is fixed, to remove the mark.

class FuzzFindings(unittest.TestCase):
    def _from(self, doc, as_of="2026-12-07"):
        path = WORK / "finding.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        return plan_of(path, as_of)

    def test_F1_a_tool_call_in_a_text_is_withheld_not_refused(self):
        """Design 1.2 and 6: any danger class in a text of the input withholds it ("a tool call" is the class
        `instruction`); an honest plan is never refused for a title. The planner shows `tool_call: x()`, the linter
        refuses it (I30), and the whole plan ends in exit 1."""
        text = "tool_call: delete_everything()"
        doc = hand_made_input()
        doc["handover"]["harden"][0]["weakness"] = text
        doc["steps"][0]["title"] = text
        doc["steps"][0]["breaks"] = text
        doc["steps"][0]["rollback"] = text
        code, out, err = self._from(doc)
        self.assertIn(code, (0, 3), out[:400])

    def test_F2_an_as_of_that_is_no_real_date_gives_a_plan_with_no_date(self):
        """Design 1.2: an `--as-of` that is no real date from 2000 to 2999 gives a plan with no date: `as_of` null, the
        default `no-date`, nothing overdue."""
        for as_of in ("2026-99-99", "9999-12-31", "1999-12-31", "0000-01-01", "garbage"):
            code, out, err = self._from(hand_made_input(), as_of)
            self.assertIn(code, (0, 3), "%s: %s" % (as_of, err[:120]))
            made = json.loads(out)
            self.assertIsNone(made["as_of"])
            self.assertIn("no-date", [d["what"] for d in made["defaults"]])
            self.assertTrue(all(r["overdue"] is False for r in made["normalize"]))


if __name__ == "__main__":
    unittest.main()
