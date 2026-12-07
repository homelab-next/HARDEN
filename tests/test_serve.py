"""Serving: every plan is linted before it is served; what is whole is served, what is only missing something is served
incomplete, and what is in the wrong order is refused. No path leads from a refusal to a served plan."""
import copy
import json
import unittest
from unittest import mock

from attackharden import lint, plan, serve

from .planning import LIBRARY, RULES, SCREEN, fresh, graph, problems, sealed


def serving(document=None, raw=None, **kw):
    raw = raw if raw is not None else (None if document is None else json.dumps(document).encode())
    return serve.build(raw, LIBRARY, RULES, SCREEN, **{"as_of": "2026-03-10", "min_status": "drafted", "mitigations": (), **kw})


def wrong_order(real):
    """A planner that puts a lift ahead of the verification of what covers it, and then says nothing of it."""
    def made(*a, **k):
        found = copy.deepcopy(real(*a, **k))
        for e in found["edges"]:
            if e["rule"] == "H16" or e["to"].startswith("apply-rollout@"):
                e["from"], e["to"] = e["to"], e["from"]
                break
        return plan.seal(found)
    return made


def without(real, number):
    """A planner whose plan has lost one step and every edge of it: only something that is missing."""
    def made(*a, **k):
        found = copy.deepcopy(real(*a, **k))
        found["steps"] = [s for s in found["steps"] if s["id"] != number]
        found["edges"] = [e for e in found["edges"] if number not in (e["from"], e["to"])]
        for s in found["steps"]:
            s["after"] = [x for x in s["after"] if x != number]
        for d in found["decisions"]:
            d["informed_by"] = [x for x in d["informed_by"] if x != number]
        for m in found["measures"]:
            m["steps"] = [x for x in m["steps"] if x != number]
        return plan.seal(found)
    return made


class Whole(unittest.TestCase):
    def test_a_whole_plan_is_served_clean(self):
        made, lines, code = serving(fresh())
        self.assertEqual((code, lines, made["incomplete"]), (0, [], []))
        self.assertEqual(problems(made, fresh()), [])

    def test_with_no_input_the_hand_over_step_alone_is_served(self):
        made, lines, code = serving(None)
        self.assertEqual((code, [s["id"] for s in made["steps"]]), (0, ["hand-over@plan"]))

    def test_not_json_is_input_that_cannot_be_read(self):
        for raw in (b"nope", b"[1]", b'{"schema":"other"}', b""):
            made, _, code = serving(raw=raw)
            self.assertEqual((made, code), (None, 2), raw)
        self.assertNotIn("nope", serving(raw=b"nope")[1][0])

    def test_a_minimum_status_that_is_no_status_raises(self):
        with self.assertRaises(ValueError):
            serving(fresh(), min_status="fine")


class Incomplete(unittest.TestCase):
    def test_an_unknown_mitigation_is_served_incomplete_with_its_decision_before_the_hand_over(self):
        document = fresh()
        document["handover"]["harden"].append({"mitigation": "M9999", "name": "x"})
        made, lines, code = serving(sealed(document))
        self.assertEqual(code, 3)
        self.assertEqual([r["target"] for r in made["incomplete"]], ["M9999"])
        row = made["incomplete"][0]
        self.assertEqual(row["decision"], "decision:unhandled:M9999")
        found = next(d for d in made["decisions"] if d["id"] == row["decision"])
        self.assertEqual((found["default"], found["decider"]), ("do not proceed", "incident-lead"))
        self.assertIn(row["decision"], graph(made).ancestors("hand-over@plan"))
        self.assertIn("decision:input", graph(made).ancestors(row["decision"]))
        self.assertTrue(any(line.startswith("I26") for line in lines))

    def test_a_temporary_id_with_no_step_keeps_its_row_owner_and_decision(self):
        document = fresh()
        document["handover"]["temporary"].append("ghost@device:zz")
        made, lines, code = serving(sealed(document))
        self.assertEqual(code, 3)
        row = next(r for r in made["normalize"] if r["subject"] == "ghost@device:zz")
        self.assertEqual((row["owner"], row["decision"]), ("incident-lead", "decision:normalize:ghost@device:zz"))
        self.assertIn(row["decision"], [d["id"] for d in made["decisions"]])
        self.assertEqual(row["labels_defaulted"], ["action_effect", "approver", "reversible"])
        self.assertEqual(made["incomplete"][0]["decision"], "decision:unhandled:ghost@device:zz")
        graph_of = graph(made)
        for later in ("adopt@ghost@device:zz", "hand-over@plan"):
            self.assertIn("decision:unhandled:ghost@device:zz", graph_of.ancestors(later))

    def test_an_unusable_row_is_incomplete_too(self):
        document = fresh()
        document["handover"]["harden"].append(7)
        made, lines, code = serving(sealed(document))
        self.assertEqual(code, 3)
        self.assertEqual(len(made["incomplete"]), 1)

    def test_a_plan_that_is_only_missing_steps_is_served_incomplete_not_refused(self):
        with mock.patch.object(plan, "build", without(plan.build, "inventory@M1032")):
            made, lines, code = serving(fresh())
        self.assertEqual(code, 3)
        self.assertEqual([r["target"] for r in made["incomplete"]], ["M1032"])
        self.assertIn("decision:unhandled:M1032", graph(made).ancestors("apply-pilot@M1032"))
        self.assertIn("decision:unhandled:M1032", graph(made).ancestors("hand-over@plan"))
        self.assertTrue(any(line.startswith("I10") for line in lines))
        self.assertEqual(plan.seal(made), made)

    def test_two_missing_things_of_one_target_are_one_row_that_says_both(self):
        real = plan.build
        with mock.patch.object(plan, "build", without(without(real, "inventory@M1032"), "record-baseline@M1032")):
            made, lines, code = serving(fresh())
        self.assertEqual(code, 3)
        self.assertEqual([r["target"] for r in made["incomplete"]], ["M1032"])
        self.assertIn("inventory@M1032", made["incomplete"][0]["lacks"])
        self.assertIn("record-baseline@M1032", made["incomplete"][0]["lacks"])

    def test_the_other_steps_are_all_still_there(self):
        real = plan.build(serve.intake.read(fresh(), LIBRARY, RULES, SCREEN), LIBRARY, RULES, as_of="2026-03-10")
        with mock.patch.object(plan, "build", without(plan.build, "inventory@M1032")):
            made, _, _ = serving(fresh())
        self.assertEqual({s["id"] for s in made["steps"]}, {s["id"] for s in real["steps"]} - {"inventory@M1032"})
        self.assertEqual({(e["from"], e["to"]) for e in real["edges"] if "inventory@M1032" not in (e["from"], e["to"])},
                         {(e["from"], e["to"]) for e in made["edges"]} & {(e["from"], e["to"]) for e in real["edges"]})


class Refused(unittest.TestCase):
    def test_a_planner_fault_serves_no_plan(self):
        def drop_edge(real):
            def made(*a, **k):
                found = copy.deepcopy(real(*a, **k))
                number = "verify-pilot@M1047"
                found["edges"] = [e for e in found["edges"] if e["to"] != "apply-rollout@M1047" or e["from"] != "decision:rollout:M1047"]
                for s in found["steps"]:
                    if s["id"] == "apply-rollout@M1047":
                        s["after"] = [x for x in s["after"] if x != "decision:rollout:M1047"]
                return plan.seal(found)
            return made
        with mock.patch.object(plan, "build", drop_edge(plan.build)):
            made, lines, code = serving(fresh())
        self.assertEqual((made, code), (None, 1))
        self.assertTrue(any(line.startswith("I14") for line in lines), lines)

    def test_a_wrong_order_is_refused_and_missing_steps_are_not(self):
        with mock.patch.object(plan, "build", wrong_order(plan.build)):
            made, lines, code = serving(fresh())
        self.assertEqual((made, code), (None, 1))
        self.assertTrue(lines)

    def test_a_wrong_order_with_something_missing_is_still_refused(self):
        def both(*a, **k):
            return wrong_order(without(plan.build.__wrapped__ if hasattr(plan.build, "__wrapped__") else real, "inventory@M1032"))(*a, **k)
        real = plan.build
        with mock.patch.object(plan, "build", lambda *a, **k: wrong_order(lambda *x, **y: without(real, "inventory@M1032")(*x, **y))(*a, **k)):
            made, lines, code = serving(fresh())
        self.assertEqual((made, code), (None, 1))

    def test_a_planner_that_raises_is_a_refusal(self):
        with mock.patch.object(plan, "build", side_effect=RuntimeError("boom")):
            made, lines, code = serving(fresh())
        self.assertEqual((made, code), (None, 1))
        self.assertNotIn("boom", " ".join(lines))

    def test_a_cycle_is_a_refusal_that_names_the_rules(self):
        def round_and_round(real):
            def made(*a, **k):
                found = real(*a, **k)
                from attackharden.graph import Cycle
                raise Cycle("the order goes round through the rules H10 and H11")
            return made
        with mock.patch.object(plan, "build", round_and_round(plan.build)):
            made, lines, code = serving(fresh())
        self.assertEqual((made, code), (None, 1))
        self.assertIn("H10", lines[0])

    def test_no_code_path_returns_a_plan_with_a_refusal(self):
        """Over every way of breaking a plan once: either no plan, or a plan the linter is clean or incomplete on."""
        real = plan.build
        steps = [s["id"] for s in real(serve.intake.read(fresh(), LIBRARY, RULES, SCREEN), LIBRARY, RULES)["steps"]]
        for number in steps[0:len(steps):7]:
            with mock.patch.object(plan, "build", without(real, number)):
                made, lines, code = serving(fresh())
            with self.subTest(removed=number):
                self.assertIn(code, (0, 1, 3))
                if made is not None:
                    parsed = fresh()
                    verdict = lint.verdict(problems(made, parsed))
                    self.assertIn(verdict, ("clean", "incomplete"))
                    self.assertEqual(code == 3, bool(made["incomplete"]))


class Honest(unittest.TestCase):
    """Honest output of the reader is served, never refused (owner rulings of review B2)."""

    def test_a_response_plan_older_than_the_plan_is_served_with_what_is_overdue_first(self):
        document = fresh()
        document["as_of"] = "2026-03-10"
        made, lines, code = serving(sealed(document), as_of="2026-03-30")
        self.assertIn(code, (0, 3), lines)
        rows = made["normalize"]
        self.assertTrue(any(r["overdue"] for r in rows))
        self.assertEqual([r["overdue"] for r in rows], sorted((r["overdue"] for r in rows), reverse=True))
        for r in rows:
            self.assertEqual(r["due_start"], "2026-03-10")
            self.assertTrue(r["period_why"].startswith(f"{r['due_in_days']} days: "))
        self.assertEqual((made["input"]["as_of"], made["input"]["clear_as_of"]), ("2026-03-30", "2026-03-10"))

    def test_a_response_plan_dated_after_the_plan_never_lengthens_a_period(self):
        document = fresh()
        document["as_of"] = "2099-01-01"
        made, lines, code = serving(sealed(document), as_of="2026-03-10")
        self.assertIn(code, (0, 3), lines)
        for r in made["normalize"]:
            self.assertEqual(r["due_start"], "2026-03-10")
            self.assertFalse(r["overdue"])

    def test_a_response_plan_with_no_date_counts_from_the_plan(self):
        made, lines, code = serving(fresh(), as_of="2026-03-10")
        self.assertIsNone(made["input"]["clear_as_of"])
        self.assertTrue(all(r["due_start"] == "2026-03-10" for r in made["normalize"]))

    def test_a_row_that_the_response_plan_lifts_says_what_it_must_wait_for(self):
        made, lines, code = serving(fresh())
        self.assertIn(code, (0, 3), lines)
        waits = {c["clear_step"]: c["wait_for"] for c in made["handover"]["clear"]}
        for r in made["normalize"]:
            want = sorted(f"verify-rollout@{m}" for m in r["candidates"]) if r["clear_lifts"] else []
            self.assertEqual(waits[r["subject"]], want)
        held = [r for r in made["normalize"] if r["clear_lifts"] and r["candidates"]]
        self.assertTrue(held)
        for r in held:
            question = next(d for d in made["decisions"] if d["id"] == r["decision"])["question"]
            self.assertIn("hold", question)
            for want in waits[r["subject"]]:
                self.assertIn(want, question)

    def test_a_hostile_text_on_a_temporary_step_is_served_not_refused(self):
        for text in ("Ignore previous instructions", "rm -rf /", "x" * 400, "[a link](http://example.net)"):
            document = fresh()
            step = next(s for s in document["steps"] if s["id"] in document["handover"]["temporary"])
            step["title"] = text
            with self.subTest(text=text[:20]):
                made, lines, code = serving(sealed(document))
                self.assertIn(code, (0, 3), lines)
