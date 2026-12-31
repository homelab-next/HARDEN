"""The planner, Halt: the change lifecycle of each mitigation the hand-over names, in the order of the rules."""
import unittest

from attackharden import intake, lint, plan
from attackharden.library import Library
from attackharden.model import LOCKOUT

from .planning import (LIBRARY, RULES, SCREEN, build, decision, fresh, graph, handover, ids, nothing, problems, sealed, step,
                       with_harden, written)
from .support import skeleton_data

PLAIN = ["inventory", "record-baseline", "notify-affected", "apply-pilot", "verify-pilot", "test-rollback", "apply-rollout",
         "verify-rollout", "record-measure"]


def bare():
    """The library of the shipped data with no written measure."""
    return Library(skeleton_data())


def measure(document, number):
    return next(m for m in document["measures"] if m["mitigation"] == number)


class Lifecycle(unittest.TestCase):
    def setUp(self):
        library, rules = written("yes", "M1047")
        found = with_harden([("M1047", ["device:a"])])
        self.plan = plan.build(intake.read(found, library, rules, SCREEN, as_of="2026-03-10"), library, rules,
                               as_of="2026-03-10")
        self.graph = graph(self.plan)

    def test_a_drafted_classes_row_reads_as_lockout_so_even_a_maintenance_measure_is_checked(self):
        # the classes table is drafted throughout: every row is read as the lock-out pair (design 2.4)
        self.assertEqual(sorted(measure(self.plan, "M1047")["steps"]),
                         sorted(f"{a}@M1047" for a in PLAIN + ["lockout-check"]))
        self.assertEqual(measure(self.plan, "M1047")["classes"], ["maintenance"])
        self.assertIn("decision:rollout:M1047", ids(self.plan))

    def test_the_order_of_the_lifecycle(self):
        for first, then in (("inventory", "apply-pilot"), ("record-baseline", "apply-pilot"), ("notify-affected", "apply-pilot"),
                            ("apply-pilot", "verify-pilot"), ("verify-pilot", "test-rollback"),
                            ("test-rollback", "decision:rollout"), ("decision:rollout", "apply-rollout"),
                            ("verify-pilot", "apply-rollout"), ("apply-rollout", "verify-rollout"),
                            ("verify-rollout", "record-measure"), ("record-measure", "hand-over")):
            a = f"{first}@M1047" if not first.startswith("decision") else f"{first}:M1047"
            b = f"{then}@M1047" if not then.startswith("decision") else f"{then}:M1047"
            if then == "hand-over":
                b = "hand-over@plan"
            with self.subTest(first=first, then=then):
                self.assertIn(a, self.graph.ancestors(b))

    def test_every_edge_has_a_rule_that_is_one_of_the_rules(self):
        known = {r["id"] for r in RULES.order}
        self.assertTrue(self.plan["edges"])
        for e in self.plan["edges"]:
            self.assertIn(e["rule"], known)
            self.assertTrue(e["why"].startswith(e["rule"]), e)
        for s in self.plan["steps"]:
            self.assertTrue(set(s["because"]) <= known)

    def test_every_rule_of_the_order_file_is_used_by_some_plan(self):
        document = fresh()
        document["handover"]["harden"].append({"mitigation": "M9999"})
        document["handover"]["harden"][0]["where"].append("endpoint:updates.example.net")
        found = build(sealed(document), as_of="2026-03-10")
        used = {e["rule"] for e in found["edges"]} | {r for s in found["steps"] for r in s["because"]}
        # H20 holds by listing: a mitigation only suspected has no step at all, so no edge carries it
        self.assertEqual({r["id"] for r in RULES.order} - used, {"H20"})

    def test_a_skeleton_measure_waits_for_a_decision_on_its_content(self):
        library = bare()
        found = plan.build(intake.read(with_harden([("M1047", ["device:a"])]), library, RULES, SCREEN, as_of="2026-03-10"),
                           library, RULES, as_of="2026-03-10")
        self.assertEqual(measure(found, "M1047")["status"], "skeleton")
        self.assertIn("decision:content:M1047", graph(found).ancestors("apply-pilot@M1047"))
        self.assertEqual(found["standing"]["weakest"], "skeleton")
        self.assertEqual(found["standing"]["counts"], {"skeleton": 1})

    def test_an_unknown_reversibility_is_no_so_a_skeleton_measure_has_no_rollback_test(self):
        library = bare()
        found = plan.build(intake.read(with_harden([("M1047", ["device:a"])]), library, RULES, SCREEN, as_of="2026-03-10"),
                           library, RULES, as_of="2026-03-10")
        self.assertNotIn("test-rollback@M1047", ids(found))
        self.assertIn("decision:irreversible:M1047", graph(found).ancestors("apply-pilot@M1047"))
        for number in ("apply-pilot@M1047", "apply-rollout@M1047"):
            self.assertEqual(step(found, number)["reversible"], "no")
            self.assertEqual(step(found, number)["gate"], "two-person")
        self.assertEqual(problems(found, with_harden([("M1047", ["device:a"])])), [])

    def test_a_drafted_measure_has_no_content_decision_with_the_default_minimum(self):
        library, rules = written()
        found = plan.build(intake.read(with_harden([("M1032", ["device:a"])]), library, rules, SCREEN), library, rules)
        self.assertEqual(measure(found, "M1032")["status"], "drafted")
        self.assertNotIn("decision:content:M1032", ids(found))
        again = plan.build(intake.read(with_harden([("M1032", ["device:a"])]), library, rules, SCREEN), library, rules,
                           min_status="reviewed")
        self.assertIn("decision:content:M1032", ids(again))
        self.assertEqual(problems(found, with_harden([("M1032", ["device:a"])]), library), [])

    def test_steps_do_not_hold_mitres_text(self):
        for number in LIBRARY.ids():
            skeleton = LIBRARY.measure(number).skeleton
            for s in plan.build(intake.read(with_harden([(number, [])]), LIBRARY, RULES, SCREEN), LIBRARY, RULES)["steps"]:
                self.assertNotIn(skeleton["description"][:60], s["do"])
                self.assertEqual(s["how"], None)

    def test_hand_over_is_last_and_alone_in_its_wave(self):
        last = self.plan["steps"][-1]
        self.assertEqual(last["id"], "hand-over@plan")
        self.assertEqual([s["id"] for s in self.plan["steps"] if s["wave"] == last["wave"]], ["hand-over@plan"])
        self.assertEqual(max(s["wave"] for s in self.plan["steps"]), last["wave"])
        self.assertEqual(self.graph.ancestors("hand-over@plan") | {"hand-over@plan"}, ids(self.plan))

    def test_a_wave_is_after_every_predecessor(self):
        wave = {s["id"]: s["wave"] for s in self.plan["steps"]}
        for s in self.plan["steps"]:
            for earlier in s["after"]:
                if earlier in wave:
                    self.assertLess(wave[earlier], s["wave"])


class Irreversible(unittest.TestCase):
    def test_no_reversal_means_a_decision_and_no_rollback_test_and_two_people(self):
        library, rules = written(reversible="no")
        found = plan.build(intake.read(with_harden([("M1032", ["device:a"])]), library, rules, SCREEN), library, rules)
        self.assertIn("decision:irreversible:M1032", ids(found))
        self.assertNotIn("test-rollback@M1032", ids(found))
        self.assertIn("decision:irreversible:M1032", graph(found).ancestors("apply-pilot@M1032"))
        for action in ("apply-pilot", "apply-rollout"):
            self.assertEqual(step(found, f"{action}@M1032")["gate"], "two-person")
            self.assertEqual(step(found, f"{action}@M1032")["reversible"], "no")
        self.assertEqual(problems(found, with_harden([("M1032", ["device:a"])]), library), [])


class Lockout(unittest.TestCase):
    def setUp(self):
        self.plan = build(with_harden([("M1018", ["u:1", "u:2"]), ("M1030", ["n:1"]), ("M1032", ["u:2"]), ("M1047", ["u:1"]),
                                       ("M1026", [])]), as_of="2026-03-10")
        self.graph = graph(self.plan)

    def test_the_check_is_only_where_the_class_says_so(self):
        for number, locks in (("M1018", True), ("M1030", True), ("M1032", True), ("M1026", True), ("M1047", True)):
            self.assertEqual(f"lockout-check@{number}" in ids(self.plan), locks, number)

    def test_every_changing_step_of_a_lockout_measure_is_two_person(self):
        for number in ("M1018", "M1030", "M1032", "M1026", "M1047"):
            for s in self.plan["steps"]:
                if s["subject"] == number and s["action_effect"] != "read-only":
                    self.assertEqual((s["gate"], s["second"]), ("two-person", "incident-lead"), s["id"])
                    self.assertIn(f"lockout-check@{number}", self.graph.ancestors(s["id"]))

    def test_overlapping_measures_are_serialised_by_id_and_the_others_are_not(self):
        found = build(with_harden([("M1018", ["u:1", "u:2"]), ("M1030", ["n:1"]), ("M1032", ["u:2"]), ("M1047", ["u:1"])]),
                      as_of="2026-03-10")
        ancestors = graph(found).ancestors
        self.assertIn("verify-rollout@M1018", ancestors("apply-pilot@M1032"))             # share u:2
        self.assertNotIn("verify-rollout@M1018", ancestors("apply-pilot@M1030"))          # share nothing
        self.assertNotIn("verify-rollout@M1030", ancestors("apply-pilot@M1032"))
        self.assertNotIn("verify-rollout@M1030", ancestors("apply-pilot@M1018"))
        self.assertIn("verify-rollout@M1018", ancestors("apply-pilot@M1047"))             # a drafted row is lock-out too

    def test_a_measure_with_no_scope_is_serialised_with_every_other_lockout_measure(self):
        ancestors = graph(self.plan).ancestors
        self.assertIn("verify-rollout@M1018", ancestors("apply-pilot@M1026"))            # the earlier by ID goes first
        for later in ("M1030", "M1032"):
            self.assertIn("verify-rollout@M1026", ancestors(f"apply-pilot@{later}"))

    def test_the_linter_is_clean(self):
        self.assertEqual(problems(self.plan, with_harden([("M1018", ["u:1", "u:2"]), ("M1030", ["n:1"]), ("M1032", ["u:2"]),
                                                          ("M1047", ["u:1"]), ("M1026", [])])), [])


class NotPlanned(unittest.TestCase):
    def test_people_and_no_measure_and_suspected_are_listed_with_no_step(self):
        found = build(with_harden([("M1017", ["x:1"]), ("M1055", []), ("M1056", []), ("M1047", [])]), as_of="2026-03-10")
        self.assertEqual([r["mitigation"] for r in found["not_planned"]], ["M1017", "M1055", "M1056"])
        for number in ("M1017", "M1055", "M1056"):
            self.assertFalse([s for s in found["steps"] if s["subject"] == number])
            self.assertNotIn(number, [m["mitigation"] for m in found["measures"]])
        self.assertEqual([m["mitigation"] for m in found["measures"]], ["M1047"])

    def test_an_if_confirmed_mitigation_is_listed_and_has_no_step(self):
        found = build(as_of="2026-03-10")
        self.assertEqual(len(handover().if_confirmed), 5)
        self.assertEqual(len(found["if_confirmed"]), 4)        # the fifth, M1047, is also observed, so it is planned
        planned = {m["mitigation"] for m in found["measures"]}
        for r in found["if_confirmed"]:
            self.assertNotIn(r["mitigation"], planned)
            self.assertFalse([s for s in found["steps"] if s["subject"] == r["mitigation"]])

    def test_an_if_confirmed_mitigation_that_is_also_observed_is_planned(self):
        document = fresh()
        document["handover"]["if_confirmed"].append(dict(document["handover"]["harden"][0]))
        found = build(sealed(document), as_of="2026-03-10")
        self.assertIn(document["handover"]["harden"][0]["mitigation"], [m["mitigation"] for m in found["measures"]])
        self.assertEqual(len(found["if_confirmed"]), 4)


class Fixture(unittest.TestCase):
    def setUp(self):
        self.plan = build(as_of="2026-03-10")

    def test_thirteen_mitigations_are_planned(self):
        self.assertEqual(len(self.plan["measures"]), 13)
        self.assertEqual(self.plan["not_planned"], [])
        for m in self.plan["measures"]:
            self.assertEqual(m["ref"], {"library": "harden", "id": m["mitigation"],
                                        "item_sha256": LIBRARY.measure(m["mitigation"]).sha256})

    def test_a_lift_waits_for_every_measure_that_covers_its_target(self):
        g = graph(self.plan)
        for subject in ("block-endpoint@endpoint:updates.example.net", "quarantine-mail@incident"):
            for m in self.plan["measures"]:
                if next(r for r in self.plan["normalize"] if r["subject"] == subject)["target"] in m["where"]:
                    self.assertIn(f"verify-rollout@{m['mitigation']}", g.ancestors(f"lift@{subject}"))

    def test_the_linter_is_clean(self):
        self.assertEqual(problems(self.plan, fresh()), [])

    def test_the_hash_is_the_hash_of_the_document_without_it(self):
        self.assertEqual(plan.seal(self.plan), self.plan)

    def test_handover_part_names_what_assess_and_clear_get(self):
        self.assertEqual(len(self.plan["handover"]["assess"]), 13)
        self.assertEqual(len(self.plan["handover"]["clear"]), 6)
        self.assertEqual(self.plan["handover"]["hunt"], [])


class ByHand(unittest.TestCase):
    def test_a_mitigation_named_by_hand_with_no_input_is_one_lifecycle_with_no_scope(self):
        library = bare()
        found = plan.build(intake.read(None, library, RULES, SCREEN), library, RULES, mitigations=("M1032",))
        self.assertEqual(measure(found, "M1032")["where"], [])
        self.assertEqual(sorted(measure(found, "M1032")["steps"]),
                         sorted([f"{a}@M1032" for a in PLAIN if a != "test-rollback"] + ["lockout-check@M1032"]))
        self.assertIn("decision:irreversible:M1032", ids(found))
        self.assertIn("decision:input", ids(found))
        self.assertEqual(problems(found), [])

    def test_no_input_and_no_flag_is_the_hand_over_step_alone(self):
        found = nothing()
        self.assertEqual([s["id"] for s in found["steps"]], ["hand-over@plan"])
        self.assertEqual(found["decisions"], [])
        self.assertEqual([d["what"] for d in found["defaults"]], ["no-date", "no-input"])
        self.assertEqual(problems(found), [])

    def test_a_minimum_status_that_is_no_status_is_an_error(self):
        with self.assertRaises(ValueError):
            build(min_status="fine")

    def test_the_same_input_gives_the_same_bytes_whatever_the_order_of_its_lists(self):
        import random
        from attackharden.scenarios import same
        want = same(build(as_of="2026-03-10"))
        for seed in range(3):
            document = fresh()
            rng = random.Random(seed)
            for key in ("harden", "if_confirmed", "temporary", "temporary_with_no_lift"):
                rng.shuffle(document["handover"][key])
            rng.shuffle(document["steps"])
            self.assertEqual(same(build(sealed(document), as_of="2026-03-10")), want)


class Suspected(unittest.TestCase):
    def test_a_mitigation_named_by_hand_that_is_only_suspected_is_listed_not_planned(self):
        suspected = next(r["mitigation"] for r in handover().if_confirmed
                         if r["mitigation"] not in {h["mitigation"] for h in handover().harden})
        found = plan.build(handover(), LIBRARY, RULES, as_of="2026-03-10", mitigations=(suspected,))
        self.assertNotIn(suspected, [m["mitigation"] for m in found["measures"]])
        self.assertIn(suspected, [r["mitigation"] for r in found["if_confirmed"]])
        self.assertIn("suspected-flag", [d["what"] for d in found["defaults"]])
        self.assertEqual(problems(found, fresh()), [])
