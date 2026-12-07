"""The changes a plan can suffer, and that the linter refuses each: what `mutate` does, and that the mutations of the
scenarios cover the list of design section 9."""
import copy
import tomllib
import unittest

from attackharden import scenarios, serve

from .planning import LIBRARY, RULES, SCREEN, problems, written
from .support import REPO
from .test_scenarios import NAMES, expect, planned

# design 9: a mutation the linter must refuse; each is (op, a test of the row, the invariant it must name)
LIST = {
    "a dropped edge": lambda r: r["op"] == "drop-edge",
    "a reversed edge": lambda r: r["op"] == "reverse-edge",
    "a removed inventory": lambda r: r["op"] == "drop-step" and r["step"].startswith("inventory@"),
    "a removed baseline": lambda r: r["op"] == "drop-step" and r["step"].startswith("record-baseline@"),
    "a removed lock-out check": lambda r: r["op"] == "drop-step" and r["step"].startswith("lockout-check@"),
    "a removed pilot verification": lambda r: r["op"] == "drop-step" and r["step"].startswith("verify-pilot@"),
    "a removed final verification": lambda r: r["op"] == "drop-step" and r["step"].startswith("verify-rollout@"),
    "a lift moved before the verification": lambda r: r["op"] == "move-before" and r["step"].startswith("lift@"),
    "a second lift": lambda r: r["op"] == "add-step" and r["like"].startswith("lift@") and r["id"] == r["like"],
    "a lift where CLEAR lifts": lambda r: r["op"] == "add-step" and r["expect"] == "I22",
    "a removed normalize row": lambda r: r["op"] == "drop-row" and r["list"] == "normalize",
    "an owner that is no role": lambda r: r["op"] == "set" and r["path"][-1] == "owner",
    "a default changed to lift": lambda r: r["op"] == "set" and r["path"][-1] == "default" and r["value"] == "lift",
    "a lowered gate": lambda r: r["op"] == "set" and r["path"][-1] == "gate" and r["value"] == "approve",
    "an effect changed to read-only": lambda r: r["op"] == "set" and r["path"][-1] == "action_effect",
    "a dropped decision": lambda r: r["op"] == "drop-row" and r["list"] == "decisions",
    "a removed incomplete row": lambda r: r["op"] == "drop-row" and r["list"] == "incomplete",
    "a planted instruction in a title": lambda r: r["op"] == "set" and r["path"][-1] == "title",
    "a stale hash": lambda r: r["op"] == "stale-hash",
}


def every_row():
    return [(name, row) for name in NAMES for row in expect(name).get("mutation", ())]


class Covered(unittest.TestCase):
    def test_the_list_of_the_design_is_covered_across_the_set(self):
        rows = every_row()
        for what, test in LIST.items():
            with self.subTest(mutation=what):
                self.assertTrue(any(test(row) for _, row in rows), what)

    def test_every_op_is_used_and_every_row_names_an_invariant(self):
        rows = every_row()
        self.assertEqual({row["op"] for _, row in rows}, set(scenarios.OPS))
        for _, row in rows:
            self.assertRegex(row["expect"], r"^I(0[1-9]|[12]\d|3[01])$")

    def test_the_invariants_named_across_the_set(self):
        self.assertGreaterEqual(len({row["expect"] for _, row in every_row()}), 15)


class Rollback(unittest.TestCase):
    def test_a_removed_rollback_test_is_refused(self):
        # no shipped measure is written, so none is known to be undoable; a written one has the test
        import json
        library, rules = written("yes")
        raw = (REPO / "tests" / "fixtures" / "clear" / "phished-workstation.json").read_bytes()
        made, lines, code = serve.build(raw, library, rules, SCREEN, as_of="2026-12-06")
        self.assertEqual((code, lines), (0, []))
        self.assertIn("test-rollback@M1032", {s["id"] for s in made["steps"]})
        changed = scenarios.mutate(made, {"op": "drop-step", "step": "test-rollback@M1032"})
        found = problems(changed, json.loads(raw), library)
        self.assertTrue(found and found[0].startswith("I15"), found[:2])


class Mutate(unittest.TestCase):
    def setUp(self):
        self.made = planned("phished-workstation")[0]

    def test_the_plan_given_is_not_changed(self):
        before = copy.deepcopy(self.made)
        scenarios.mutate(self.made, {"op": "drop-step", "step": "inventory@M1032"})
        self.assertEqual(self.made, before)

    def test_a_mutation_is_sealed_again_except_a_stale_hash(self):
        from attackharden import contract
        for row in ({"op": "set", "path": ["steps", {"id": "apply-pilot@M1032"}, "breaks"], "value": "Nothing."},
                    {"op": "drop-step", "step": "inventory@M1032"}):
            found = scenarios.mutate(self.made, row)
            self.assertEqual(found["sha256"], contract.sha256({k: v for k, v in found.items() if k != "sha256"}))
        stale = scenarios.mutate(self.made, {"op": "stale-hash", "path": ["steps", {"id": "apply-pilot@M1032"}, "breaks"],
                                             "value": "Nothing."})
        self.assertEqual(stale["sha256"], self.made["sha256"])
        self.assertNotEqual(stale["steps"], self.made["steps"])

    def test_a_dropped_step_leaves_nothing_that_names_it_and_keeps_the_order_around_it(self):
        found = scenarios.mutate(self.made, {"op": "drop-step", "step": "verify-pilot@M1032"})
        self.assertNotIn("verify-pilot@M1032", str(found["edges"]) + str(found["decisions"]) + str(found["measures"]))
        self.assertTrue(all("verify-pilot@M1032" not in s["after"] for s in found["steps"]))
        reach = scenarios.reach(found)
        self.assertIn("apply-pilot@M1032", reach["decision:rollout:M1032"])

    def test_after_and_edges_still_say_the_same(self):
        for row in ({"op": "drop-edge", "from": "decision:content:M1032", "to": "apply-pilot@M1032"},
                    {"op": "reverse-edge", "from": "verify-rollout@M1018", "to": "lockout-check@M1026"},
                    {"op": "drop-step", "step": "inventory@M1032"}):
            found = scenarios.mutate(self.made, row)
            edges = {(e["from"], e["to"]) for e in found["edges"]}
            for s in found["steps"]:
                self.assertEqual(s["after"], sorted(a for a, b in edges if b == s["id"]), row)

    def test_what_cannot_be_made_is_a_value_error_not_a_silent_no_change(self):
        for row in ({"op": "nope"}, {"op": "drop-step", "step": "inventory@M4242"}, {"op": "drop-edge", "from": "a", "to": "b"},
                    {"op": "drop-row", "list": "normalize", "value": "nothing"}, {"op": "add-step", "like": "x", "id": "y"},
                    {"op": "move-before", "step": "x", "before": "y"}):
            with self.assertRaises(ValueError, msg=row):
                scenarios.mutate(self.made, row)
        with self.assertRaises(KeyError):
            scenarios.mutate(self.made, {"op": "set", "path": ["steps", {"id": "nothing"}, "gate"], "value": "none"})
