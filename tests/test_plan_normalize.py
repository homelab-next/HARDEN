"""The planner, Normalize: every temporary measure of the response has a row, an owner, a due date and a decision."""
import unittest

from attackharden import lint
from attackharden.model import KEEP

from .planning import LIBRARY, RULES, build, decision, fresh, graph, ids, nothing, problems, sealed, step

SIX = ["block-endpoint@endpoint:updates.example.net", "disable-account@user:adm.kline", "disable-account@user:m.ortiz",
       "isolate-host@device:fs-02", "isolate-host@device:ws-0142", "quarantine-mail@incident"]
NO_LIFT = ("block-endpoint@endpoint:updates.example.net", "quarantine-mail@incident")


def row(document, subject):
    return next(r for r in document["normalize"] if r["subject"] == subject)


class Rows(unittest.TestCase):
    def setUp(self):
        self.plan = build(as_of="2026-03-10")
        self.steps = {s["id"]: s for s in fresh()["steps"]}

    def test_one_row_and_one_decision_for_each_of_the_six(self):
        self.assertEqual(sorted(r["subject"] for r in self.plan["normalize"]), SIX)
        for subject in SIX:
            with self.subTest(subject=subject):
                self.assertEqual(row(self.plan, subject)["decision"], f"decision:normalize:{subject}")
                self.assertEqual(decision(self.plan, f"decision:normalize:{subject}")["default"], KEEP)

    def test_the_owner_is_the_approver_of_the_response_step(self):
        for subject in SIX:
            with self.subTest(subject=subject):
                self.assertEqual(row(self.plan, subject)["owner"], self.steps[subject]["approver"])
                self.assertEqual(decision(self.plan, f"decision:normalize:{subject}")["decider"],
                                 self.steps[subject]["approver"])

    def test_the_period_is_the_rules_and_the_due_date_follows_it(self):
        for found in self.plan["normalize"]:
            if found["action"] in RULES.known_actions:
                self.assertEqual(found["due_in_days"], RULES.days(found["action"], "LOW"))
            else:          # an action word the rules do not list has the shortest period (design 3.4)
                self.assertEqual(found["due_in_days"], RULES.shortest("LOW")[0])
        self.assertEqual(row(self.plan, "disable-account@user:m.ortiz")["due_in_days"], 14)
        self.assertEqual(row(self.plan, "disable-account@user:m.ortiz")["due"], "2026-03-24")
        self.assertEqual(row(self.plan, "isolate-host@device:fs-02")["due"], "2026-03-17")
        self.assertEqual(decision(self.plan, "decision:normalize:disable-account@user:m.ortiz")["due"], "2026-03-24")
        self.assertFalse(any(r["overdue"] for r in self.plan["normalize"]))

    def test_high_severity_halves_the_period(self):
        document = fresh()
        document["declaration"]["severity"] = "HIGH"
        found = build(sealed(document), as_of="2026-03-10")
        self.assertEqual(row(found, "disable-account@user:m.ortiz")["due_in_days"], 7)
        self.assertEqual(row(found, "disable-account@user:m.ortiz")["due"], "2026-03-17")
        self.assertEqual(row(found, "isolate-host@device:fs-02")["due_in_days"], 3)

    def test_what_is_overdue_is_first_and_counts_from_the_date_of_the_response_plan(self):
        document = fresh()
        document["as_of"] = "2026-03-10"
        found = build(sealed(document), as_of="2026-03-20", read_as_of="2026-03-20")
        late = [r["subject"] for r in found["normalize"] if r["overdue"]]
        self.assertEqual(late, ["block-endpoint@endpoint:updates.example.net", "isolate-host@device:fs-02",
                                "isolate-host@device:ws-0142", "quarantine-mail@incident"])    # the last has an action the rules do not list: 7 days
        self.assertEqual([r["subject"] for r in found["normalize"][:4]], late)
        self.assertEqual(row(found, "isolate-host@device:fs-02")["due"], "2026-03-17")
        later = build(sealed(document), as_of="2026-03-30")
        self.assertTrue(all(r["overdue"] for r in later["normalize"]))

    def test_with_no_date_there_is_no_due_date(self):
        found = build()
        self.assertIsNone(found["as_of"])
        for r in found["normalize"]:
            self.assertIsNone(r["due"])
            self.assertFalse(r["overdue"])
            self.assertGreaterEqual(r["due_in_days"], 1)
        self.assertIn("no-date", [d["what"] for d in found["defaults"]])

    def test_a_row_keeps_what_the_response_said_of_the_step(self):
        found = row(self.plan, "isolate-host@device:fs-02")
        self.assertEqual((found["action"], found["target"], found["state"]), ("isolate-host", "device:fs-02", "assumed-in-force"))
        self.assertEqual(found["labels_defaulted"], [])
        self.assertEqual(found["title"], self.steps["isolate-host@device:fs-02"]["title"][:300])


class Steps(unittest.TestCase):
    def setUp(self):
        self.plan = build(as_of="2026-03-10")
        self.graph = graph(self.plan)

    def test_the_two_with_no_lift_have_a_lift_and_a_verification_after_it(self):
        for subject in NO_LIFT:
            with self.subTest(subject=subject):
                lift = step(self.plan, f"lift@{subject}")
                self.assertEqual(lift["gate"], "two-person")
                self.assertEqual(lift["action_effect"], "changes")
                self.assertEqual(lift["only_if"], {"decision": f"decision:normalize:{subject}", "answers": ["lift", "replace"]})
                self.assertFalse(row(self.plan, subject)["clear_lifts"])
                self.assertIn(f"lift@{subject}", self.graph.ancestors(f"verify-after-lift@{subject}"))

    def test_the_four_that_the_response_lifts_have_no_lift_step(self):
        for subject in set(SIX) - set(NO_LIFT):
            with self.subTest(subject=subject):
                self.assertNotIn(f"lift@{subject}", ids(self.plan))
                self.assertNotIn(f"verify-after-lift@{subject}", ids(self.plan))
                self.assertTrue(row(self.plan, subject)["clear_lifts"])
                answers = [o["answer"] for o in decision(self.plan, f"decision:normalize:{subject}")["options"]]
                self.assertEqual(answers, ["lifted-by-clear", "make-permanent", "keep"])
        self.assertEqual(row(self.plan, "isolate-host@device:fs-02")["clear_lift"], "lift-isolation@device:fs-02")
        self.assertEqual(row(self.plan, "disable-account@user:adm.kline")["clear_lift"], "enable-account@user:adm.kline")
        self.assertEqual(row(self.plan, "disable-account@user:m.ortiz")["clear_lift"], "enable-account@user:m.ortiz")
        for subject in NO_LIFT:
            self.assertIsNone(row(self.plan, subject)["clear_lift"])

    def test_the_others_offer_every_answer(self):
        answers = [o["answer"] for o in decision(self.plan, f"decision:normalize:{NO_LIFT[0]}")["options"]]
        self.assertEqual(answers, ["make-permanent", "replace", "lift", "keep"] if self.plan["normalize"][0] and any(
            r["candidates"] for r in self.plan["normalize"] if r["subject"] == NO_LIFT[0]) else ["make-permanent", "lift", "keep"])

    def test_replace_is_offered_only_where_a_measure_of_the_plan_covers_the_target(self):
        for r in self.plan["normalize"]:
            if r["clear_lifts"]:
                continue
            answers = [o["answer"] for o in decision(self.plan, r["decision"])["options"]]
            with self.subTest(subject=r["subject"]):
                self.assertEqual("replace" in answers, bool(r["candidates"]))

    def test_a_look_before_the_decision_and_a_record_after_it(self):
        for subject in SIX:
            with self.subTest(subject=subject):
                number = f"decision:normalize:{subject}"
                self.assertIn(f"confirm-in-force@{subject}", self.graph.ancestors(number))
                self.assertIn(number, self.graph.ancestors(f"record-owner@{subject}"))
                self.assertEqual(decision(self.plan, number)["informed_by"], [f"confirm-in-force@{subject}"])

    def test_adopt_is_offered_only_for_make_permanent(self):
        for subject in SIX:
            self.assertEqual(step(self.plan, f"adopt@{subject}")["only_if"],
                             {"decision": f"decision:normalize:{subject}", "answers": ["make-permanent"]})
            self.assertIn(f"adopt@{subject}", self.graph.ancestors(f"record-owner@{subject}"))

    def test_the_decision_waits_for_nothing_but_the_input_and_its_own_look(self):
        for subject in SIX:
            self.assertEqual(self.graph.ancestors(f"decision:normalize:{subject}"),
                             {"decision:input", f"confirm-in-force@{subject}"})

    def test_candidates_are_the_planned_measures_that_hold_the_target(self):
        planned = {m["mitigation"]: m["where"] for m in self.plan["measures"]}
        for found in self.plan["normalize"]:
            want = sorted(n for n, where in planned.items() if found["target"] in where)
            self.assertEqual(found["candidates"], want)
        self.assertTrue(row(self.plan, "isolate-host@device:fs-02")["candidates"])
        self.assertEqual(row(self.plan, "quarantine-mail@incident")["candidates"], [])
        self.assertIn("No measure of this plan replaces it", decision(self.plan, f"decision:normalize:{NO_LIFT[1]}")["question"])

    def test_a_lift_waits_for_the_final_verification_of_every_covering_measure(self):
        lift = f"lift@{NO_LIFT[0]}"
        for number in row(self.plan, NO_LIFT[0])["candidates"]:
            self.assertIn(f"verify-rollout@{number}", self.graph.ancestors(lift))

    def test_the_default_of_every_decision_on_a_temporary_measure_blocks_no_lift(self):
        for subject in NO_LIFT:
            self.assertEqual(decision(self.plan, f"decision:normalize:{subject}")["blocks"],
                             sorted([f"adopt@{subject}", f"verify-adopt@{subject}", f"lift@{subject}"]))

    def test_the_linter_is_clean(self):
        self.assertEqual(problems(self.plan, fresh()), [])


class Alone(unittest.TestCase):
    def test_no_input_is_a_plan_of_the_hand_over_alone(self):
        found = nothing()
        self.assertEqual([s["id"] for s in found["steps"]], ["hand-over@plan"])
        self.assertEqual(found["decisions"], [])
        self.assertEqual(found["normalize"], [])
        self.assertIn("no-input", [d["what"] for d in found["defaults"]])


class Dates(unittest.TestCase):
    def test_day_numbers_round_trip_over_every_day_of_four_hundred_years(self):
        from attackharden import plan
        day, number = None, plan.day_number("2000-03-01")
        self.assertEqual(plan._text(number), "2000-03-01")
        for step in range(146097 * 2):
            self.assertEqual(plan.day_number(plan._text(number + step)), number + step)
        self.assertEqual(plan._text(plan.day_number("2024-02-28") + 2), "2024-03-01")
        self.assertEqual(plan._text(plan.day_number("2100-02-28") + 1), "2100-03-01")
        self.assertEqual(plan._text(plan.day_number("2026-12-31") + 1), "2027-01-01")
        self.assertIsNone(plan.day_number("2026-02-30"))
        self.assertIsNone(plan.day_number("2026-13-01"))
        self.assertIsNone(plan.day_number("not a date"))
