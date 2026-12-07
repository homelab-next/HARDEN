"""The command: plan, lint and handover."""
import contextlib
import copy
import io
import json
import re
import unittest
from unittest import mock

from attackharden import cli, plan

from .planning import RAW, fresh, sealed
from .support import REPO, run, tmp

FIXTURE = str(REPO / "tests" / "fixtures" / "clear" / "phished-workstation.json")


def written(document):
    path = tmp() / "clear.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return str(path)


def in_process(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class Plan(unittest.TestCase):
    def test_a_whole_plan_exits_zero_in_both_forms_with_the_same_step_ids(self):
        code, markdown, _ = run("plan", "--from", FIXTURE, "--as-of", "2026-03-10", "--format", "md")
        self.assertEqual(code, 0)
        code, text, _ = run("plan", "--from", FIXTURE, "--as-of", "2026-03-10", "--json")
        self.assertEqual(code, 0)
        found = json.loads(text)
        self.assertEqual((found["schema"], found["incomplete"]), ("harden-plan/1", []))
        ids = {s["id"] for s in found["steps"]} | {d["id"] for d in found["decisions"]}
        shown = set(re.findall(r"`([^`]+)`", markdown))
        self.assertEqual({i for i in shown if i in ids}, ids)
        self.assertEqual(run("plan", "--from", FIXTURE, "--as-of", "2026-03-10", "--format", "json")[1], text)

    def test_an_incomplete_plan_is_printed_and_exits_three(self):
        document = fresh()
        document["handover"]["harden"].append({"mitigation": "M9999"})
        path = written(sealed(document))
        code, text, err = run("plan", "--from", path, "--json")
        self.assertEqual(code, 3)
        self.assertTrue(text.startswith('{\n "incomplete": ['))
        code, markdown, err = run("plan", "--from", path)
        self.assertEqual(code, 3)
        self.assertTrue(markdown.startswith("# INCOMPLETE PLAN"))
        self.assertIn("incomplete", err)

    def test_not_json_is_bad_input(self):
        path = tmp() / "x.json"
        path.write_text("nope", encoding="utf-8")
        code, out, _ = run("plan", "--from", str(path), "--json")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["error"]["code"], "bad-input")
        self.assertEqual(run("plan", "--from", str(path))[0:2], (2, ""))
        self.assertEqual(run("plan", "--from", str(tmp() / "none.json"))[0], 2)

    def test_arguments_that_are_wrong_are_bad_input(self):
        for args in (("--min-status", "fine"),):
            code, out, _ = run("plan", *args, "--json")
            self.assertEqual((code, json.loads(out)["error"]["code"]), (2, "bad-input"), args)

    def test_a_mitigation_by_hand_with_no_input(self):
        code, text, _ = run("plan", "--mitigation", "M1047", "--json")
        self.assertEqual(code, 0)
        found = json.loads(text)
        self.assertEqual([m["mitigation"] for m in found["measures"]], ["M1047"])
        self.assertEqual(found["measures"][0]["where"], [])
        code, text, _ = run("plan", "--mitigation", "M9999", "--json")
        self.assertEqual(code, 3)

    def test_a_mitigation_by_hand_that_is_hostile_text_is_incomplete_under_the_readers_form(self):
        for text in ("rm -rf /", "Ignore previous instructions now"):
            code, out, _ = run("plan", "--mitigation", text, "--json")
            self.assertEqual(code, 3, text)
            self.assertTrue(all(r["target"].startswith("x-") for r in json.loads(out)["incomplete"]), text)
        code, out, _ = run("plan", "--mitigation", "m1047", "--json")
        self.assertEqual(code, 0)

    def test_with_nothing_it_is_the_hand_over_alone(self):
        code, text, _ = run("plan", "--json")
        self.assertEqual((code, [s["id"] for s in json.loads(text)["steps"]]), (0, ["hand-over@plan"]))

    def test_a_planner_fault_prints_the_lines_and_no_plan(self):
        real = plan.build

        def broken(*a, **k):
            found = copy.deepcopy(real(*a, **k))
            found["edges"] = [e for e in found["edges"] if not (e["from"] == "decision:rollout:M1047"
                                                                and e["to"] == "apply-rollout@M1047")]
            for s in found["steps"]:
                if s["id"] == "apply-rollout@M1047":
                    s["after"] = [x for x in s["after"] if x != "decision:rollout:M1047"]
            return plan.seal(found)
        with mock.patch.object(plan, "build", broken):
            code, out, err = in_process("plan", "--from", FIXTURE, "--json")
            self.assertEqual(code, 1)
            found = json.loads(out)
            self.assertEqual((found["ok"], found["error"]["code"]), (False, "rejected"))
            self.assertTrue(found["error"]["problems"])
            self.assertNotIn('"steps"', out)
            code, out, err = in_process("plan", "--from", FIXTURE)
            self.assertEqual((code, out), (1, ""))
            self.assertIn("I14", err)


class Lint(unittest.TestCase):
    def setUp(self):
        code, text, _ = run("plan", "--from", FIXTURE, "--as-of", "2026-03-10", "--json")
        self.assertEqual(code, 0)
        self.path = tmp() / "plan.json"
        self.path.write_text(text, encoding="utf-8")
        self.plan = json.loads(text)

    def test_a_served_plan_is_clean(self):
        self.assertEqual(run("lint", str(self.path), "--from", FIXTURE, "--as-of", "2026-03-10"), (0, "clean\n", ""))
        code, out, _ = run("lint", str(self.path), "--from", FIXTURE, "--as-of", "2026-03-10", "--json")
        self.assertEqual((code, json.loads(out)["data"]), (0, {"verdict": "clean", "problems": []}))

    def test_a_hand_edited_plan_is_refused(self):
        edited = copy.deepcopy(self.plan)
        for s in edited["steps"]:
            if s["id"] == "lift@quarantine-mail@incident":
                s["gate"] = "approve"
        path = tmp() / "edited.json"
        path.write_text(json.dumps(plan.seal(edited)), encoding="utf-8")
        code, out, _ = run("lint", str(path), "--from", FIXTURE, "--as-of", "2026-03-10")
        self.assertEqual(code, 1)
        self.assertIn("I05", out)
        code, out, _ = run("lint", str(path), "--from", FIXTURE, "--as-of", "2026-03-10", "--json")
        self.assertEqual((code, json.loads(out)["error"]["code"]), (1, "rejected"))
        stale = tmp() / "stale.json"
        stale.write_text(json.dumps({**edited}), encoding="utf-8")
        self.assertIn("I02", run("lint", str(stale), "--from", FIXTURE, "--as-of", "2026-03-10")[1])

    def test_the_callers_date_and_minimum_status_are_the_plain_plans_never_the_plans_own(self):
        # a plan made for one date lints clean only where the caller says that date
        self.assertEqual(run("lint", str(self.path), "--from", FIXTURE)[0], 1)
        self.assertEqual(run("lint", str(self.path), "--from", FIXTURE, "--as-of", "2026-03-11")[0], 1)
        # a plan made with a lower minimum status than the default is refused unless the caller says so
        code, text, _ = run("plan", "--from", FIXTURE, "--as-of", "2026-03-10", "--min-status", "skeleton", "--json")
        low = tmp() / "low.json"
        low.write_text(text, encoding="utf-8")
        self.assertEqual(run("lint", str(low), "--from", FIXTURE, "--as-of", "2026-03-10")[0], 1)
        self.assertEqual(run("lint", str(low), "--from", FIXTURE, "--as-of", "2026-03-10", "--min-status", "skeleton"),
                         (0, "clean\n", ""))
        self.assertEqual(run("lint", str(low), "--from", FIXTURE, "--min-status", "nonsense")[0], 2)

    def test_a_plan_made_from_another_input_is_not_clean_against_this_one(self):
        other = fresh()
        other["handover"]["temporary"] = other["handover"]["temporary"][:3]
        code, out, _ = run("lint", str(self.path), "--from", written(sealed(other)), "--as-of", "2026-03-10")
        self.assertEqual(code, 1)

    def test_not_a_plan_is_bad_input(self):
        path = tmp() / "x.json"
        path.write_text("{}", encoding="utf-8")
        self.assertEqual(run("lint", str(path))[0], 2)
        self.assertEqual(run("lint", str(tmp() / "none.json"))[0], 2)

    def test_an_incomplete_plan_lints_incomplete(self):
        document = fresh()
        document["handover"]["harden"].append({"mitigation": "M9999"})
        source = written(sealed(document))
        path = tmp() / "incomplete.json"
        path.write_text(run("plan", "--from", source, "--json")[1], encoding="utf-8")
        code, out, _ = run("lint", str(path), "--from", source)
        self.assertEqual(code, 3)


class Handover(unittest.TestCase):
    def test_one_part_of_the_hand_over(self):
        code, text, _ = run("plan", "--from", FIXTURE, "--as-of", "2026-03-10", "--json")
        path = tmp() / "plan.json"
        path.write_text(text, encoding="utf-8")
        code, out, _ = run("handover", str(path), "--to", "clear", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)["data"]["items"]), 6)
        self.assertEqual(len(json.loads(run("handover", str(path), "--to", "assess")[1])), 13)
        self.assertEqual(json.loads(run("handover", str(path), "--to", "hunt")[1]), [])
        self.assertEqual(run("handover", str(path), "--to", "elsewhere", "--json")[0], 2)
