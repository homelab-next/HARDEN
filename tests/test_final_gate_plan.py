"""The final gate, the planner side (design 14, items 1 to 6 and 11): one measure after another, no plan date, the
shortest period, a damaged severity, honest texts, two roles and the hand-back."""
import json
import unittest

from attackharden import plan, serve

from .planning import LIBRARY, RULES, SCREEN, fresh, graph, sealed, step

BLOCK = "block-endpoint@endpoint:updates.example.net"


def serving(document, as_of="2026-03-10"):
    return serve.build(json.dumps(sealed(document)).encode(), LIBRARY, RULES, SCREEN, as_of=as_of)


def row(made, subject):
    return next(r for r in made["normalize"] if r["subject"] == subject)


class Overlap(unittest.TestCase):
    def test_the_later_measure_is_re_checked_after_the_earlier_is_verified(self):
        made, _, _ = serving(fresh())
        g = graph(made)
        locked = sorted(m["mitigation"] for m in made["measures"] if f"lockout-check@{m['mitigation']}" in {s["id"] for s in made["steps"]})
        self.assertGreater(len(locked), 2)
        for i, earlier in enumerate(locked):
            for later in locked[i + 1:]:
                a, b = (set(next(m for m in made["measures"] if m["mitigation"] == n)["where"]) for n in (earlier, later))
                if not a or not b or a & b:
                    for name in ("lockout-check", "record-baseline", "notify-affected", "apply-pilot"):
                        self.assertIn(f"verify-rollout@{earlier}", g.ancestors(f"{name}@{later}"), (earlier, later, name))


class NoDate(unittest.TestCase):
    def test_with_no_as_of_the_plan_has_no_date_whatever_clears_date_is(self):
        document = fresh()
        document["as_of"] = "2099-06-01"
        made, _, _ = serving(document, as_of=None)
        self.assertIsNone(made["as_of"])
        self.assertIsNone(made["input"]["as_of"])
        self.assertEqual(made["input"]["clear_as_of"], "2099-06-01")
        self.assertIn("no-date", [d["what"] for d in made["defaults"]])
        for r in made["normalize"]:
            self.assertEqual((r["due_start"], r["overdue"]), ("2099-06-01", False))
            self.assertEqual(r["due"], plan._text(plan.day_number("2099-06-01") + r["due_in_days"]))

    def test_no_date_at_all_has_no_due_date(self):
        document = fresh()
        document.pop("as_of", None)
        made, _, _ = serving(document, as_of=None)
        self.assertTrue(all(r["due"] is None and r["due_start"] is None and r["overdue"] is False for r in made["normalize"]))

    def test_only_the_years_2000_to_2999_are_a_date(self):
        for bad in ("1999-12-31", "3000-01-01", "9998-12-31", "0001-01-01"):
            made, _, _ = serving(fresh(), as_of=bad)
            self.assertIsNone(made["as_of"], bad)
        made, _, _ = serving(fresh(), as_of="2000-01-01")
        self.assertEqual(made["as_of"], "2000-01-01")

    def test_a_mistyped_as_of_says_that_nothing_can_be_overdue(self):
        made, _, _ = serving(fresh(), as_of="2026-13-45")
        said = next(d for d in made["defaults"] if d["what"] == "no-date")
        self.assertIn("nothing can be overdue", said["used"])
        self.assertIn("not a real date", said["why"])


class Periods(unittest.TestCase):
    def test_a_row_with_no_step_or_a_shared_step_has_the_shortest_period(self):
        document = fresh()
        document["handover"]["temporary"].append("ghost@device:zz-1")
        document["steps"].append({**document["steps"][0], "target": "other:x"})
        document["declaration"] = {"severity": "LOW"}
        made, _, _ = serving(document)
        ghost = row(made, "ghost@device:zz-1")
        self.assertEqual(ghost["due_in_days"], 7)
        self.assertIn("shortest", ghost["period_why"])
        document["declaration"] = {"severity": "HIGH"}
        made, _, _ = serving(document)
        self.assertEqual(row(made, "ghost@device:zz-1")["due_in_days"], 3)

    def test_a_shared_step_id_is_the_shortest_too(self):
        document = fresh()
        first = next(s for s in document["steps"] if s["id"] in document["handover"]["temporary"] and s["action"] != "isolate-host")
        document["steps"].append({**first, "target": "device:elsewhere"})
        document["declaration"] = {"severity": "LOW"}
        made, _, _ = serving(document)
        self.assertEqual(row(made, first["id"])["due_in_days"], 7)


class Severity(unittest.TestCase):
    def test_a_present_severity_that_is_null_or_no_word_is_critical_an_absent_one_is_low(self):
        for value, want in ((None, "CRITICAL"), ("loud", "CRITICAL"), (5, "CRITICAL"), ("MODERATE", "MODERATE")):
            document = fresh()
            document["declaration"] = {"severity": value}
            self.assertEqual(serving(document)[0]["input"]["severity"], want, value)
        document = fresh()
        document["declaration"] = {}
        self.assertEqual(serving(document)[0]["input"]["severity"], "LOW")
        document.pop("declaration")
        self.assertEqual(serving(document)[0]["input"]["severity"], "LOW")


class Texts(unittest.TestCase):
    def test_a_lift_option_with_no_covering_measure_says_nothing_is_verified(self):
        made, _, _ = serving(fresh())
        found = [r for r in made["normalize"] if not r["candidates"] and not r["clear_lifts"]]
        self.assertTrue(found)
        for r in found:
            means = next(o["means"] for o in next(d for d in made["decisions"] if d["id"] == r["decision"])["options"]
                         if o["answer"] == "lift")
            self.assertIn("no measure of this plan covers its target; nothing is verified before it", means)
            self.assertNotIn("are verified", means)

    def test_an_empty_breaks_reads_not_stated(self):
        document = fresh()
        for s in document["steps"]:
            s["breaks"] = ""
        made, _, _ = serving(document)
        self.assertTrue(all(r["breaks"] == "(not stated)" for r in made["normalize"]))


class Second(unittest.TestCase):
    def test_a_second_person_is_never_the_approver(self):
        made, _, _ = serving(fresh())
        for s in made["steps"]:
            if s["second"] is not None:
                self.assertNotEqual(s["second"], s["approver"], s["id"])
        self.assertEqual(plan.second_of("incident-lead"), "system-owner")
        self.assertEqual(plan.second_of("network-admin"), "incident-lead")


class WaitFor(unittest.TestCase):
    def test_a_name_is_a_verb_at_a_target_and_a_list_has_at_most_twenty(self):
        self.assertEqual(plan._wait_for(["M1018", "M1020"], False), ["verify-rollout@M1018", "verify-rollout@M1020"])
        many = [f"M{1000 + i}" for i in range(30)]
        names = plan._wait_for(many, False)
        self.assertEqual(len(names), 20)
        self.assertEqual(names[0], "review-coverage@11")
        self.assertEqual(plan._wait_for(many, True)[:2], ["review-coverage@12", "scope-unhandled@plan"])
        self.assertEqual(len(plan._wait_for(many, True)), 20)
        self.assertEqual(plan._wait_for([], True), ["scope-unhandled@plan"])
        self.assertEqual(plan._wait_for([f"M{1000 + i}" for i in range(19)], True)[0], "scope-unhandled@plan")

    def test_every_name_has_the_form_clear_reads(self):
        import re
        made, _, _ = serving(fresh())
        for c in made["handover"]["clear"]:
            for name in c["wait_for"]:
                self.assertRegex(name, r"[a-z][a-z0-9-]{0,40}@[A-Za-z0-9._:-]{1,60}")

    def test_the_hand_back_stands_exactly_where_a_wait_for_is_not_empty(self):
        made, _, _ = serving(fresh())
        held = sorted(c["clear_step"] for c in made["handover"]["clear"] if c["wait_for"])
        self.assertTrue(held)
        back = made["handover"]["hardening_handback"]
        self.assertEqual(set(back), {"clear_plan_sha256", "rows", "clear_must", "executor_carries"})
        self.assertEqual((back["rows"], back["clear_plan_sha256"]), (held, made["input"]["clear_plan_sha256"]))
        self.assertEqual(back["clear_must"], plan.CLEAR_MUST)
        none = fresh()
        none["handover"]["temporary_with_no_lift"] = list(none["handover"]["temporary"])
        made, _, _ = serving(none)
        self.assertNotIn("hardening_handback", made["handover"])

    def test_a_cut_scope_is_one_name_on_every_clear_lifted_row(self):
        document = fresh()
        document["handover"]["harden"] = [{**document["handover"]["harden"][0],
                                            "where": [f"device:h{i:05d}" for i in range(5100)]}]
        made, _, code = serving(document)
        self.assertEqual(code, 3)
        for c in made["handover"]["clear"]:
            if c["clear_lifts"]:
                self.assertIn("scope-unhandled@plan", c["wait_for"])
        self.assertTrue(all("decision:unhandled" not in n for c in made["handover"]["clear"] for n in c["wait_for"]))


class Plain(unittest.TestCase):
    def test_a_plan_with_no_context_key_is_held_against_the_plain_plan(self):
        raw = json.dumps(sealed(fresh())).encode()
        made, _, _ = serve.build(raw, LIBRARY, RULES, SCREEN, as_of="2026-03-10")
        edited = json.loads(json.dumps(made))
        edited["defaults"] = []
        edited = plan.seal(edited)
        _, verdict, lines = serve.lint_plan(edited, raw, LIBRARY, RULES, SCREEN)
        self.assertEqual(verdict, "refused")
        self.assertTrue(any(str(l).startswith("I31") for l in lines))
        edited = json.loads(json.dumps(made))
        pilot = next(s for s in edited["steps"] if s["id"].startswith("apply-pilot@"))
        pilot["approver"] = "executive" if pilot["approver"] != "executive" else "legal"
        _, verdict, _ = serve.lint_plan(plan.seal(edited), raw, LIBRARY, RULES, SCREEN)
        self.assertEqual(verdict, "refused")


if __name__ == "__main__":
    unittest.main()
