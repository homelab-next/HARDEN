"""The eight shipped scenarios: each plans as its `expect.toml` says, the linter is clean, the bytes are the same, and
every mutation is refused."""
import json
import shutil
import tomllib
import unittest

from attackharden import contract, scenarios
from attackharden.library import DATA, Library

from .planning import LIBRARY, RULES, SCREEN
from .support import REPO, run, tmp

NAMES = ["empty-handover", "hostile-handover", "hunt-outcome-only", "identity-no-foothold", "leaked-cloud-key",
         "overdue-critical", "phished-workstation", "ransomware-in-progress"]
CLEAR_MADE = NAMES[2:5] + NAMES[6:]
HAND_WRITTEN = ("empty-handover", "hostile-handover", "overdue-critical")
EMPTY = ("empty-handover",)


def folder(name):
    return DATA / "scenarios" / name


def expect(name):
    return tomllib.loads((folder(name) / "expect.toml").read_text(encoding="utf-8"))


def planned(name):
    from attackharden import serve
    raw = (folder(name) / "clear-plan.json").read_bytes()
    return serve.build(raw, LIBRARY, RULES, SCREEN, as_of=expect(name).get("as_of"))


class Shipped(unittest.TestCase):
    def test_the_eight_are_there(self):
        self.assertEqual(scenarios.names(LIBRARY), NAMES)

    def test_every_scenario_passes(self):
        for name in NAMES:
            with self.subTest(scenario=name):
                self.assertEqual(scenarios.run(LIBRARY, RULES, SCREEN, name), [])

    def test_the_command_runs_them_all(self):
        code, out, err = run("scenarios")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual([line.split(":")[0] for line in out.splitlines()], NAMES)
        self.assertNotIn("FAILED", out)
        code, out, _ = run("scenarios", "--json")
        self.assertEqual(code, 0)
        self.assertEqual([r["name"] for r in json.loads(out)["data"]["scenarios"]], NAMES)

    def test_every_response_plan_is_sealed_and_invented(self):
        for name in NAMES:
            document = json.loads((folder(name) / "clear-plan.json").read_text(encoding="utf-8"))
            self.assertEqual(document["schema"], "clear-plan/1")
            self.assertEqual(document["sha256"], contract.sha256({k: v for k, v in document.items() if k != "sha256"}), name)

    def test_the_five_made_by_clear_are_stored_as_clear_wrote_them(self):
        # the phished one is also the fixture of the other tests, made by the same command
        self.assertEqual((folder("phished-workstation") / "clear-plan.json").read_bytes(),
                         (REPO / "tests" / "fixtures" / "clear" / "phished-workstation.json").read_bytes())
        for name in CLEAR_MADE:
            document = json.loads((folder(name) / "clear-plan.json").read_text(encoding="utf-8"))
            self.assertEqual(document["library"], "clear", name)
            self.assertIn("steps", document)
            self.assertIn("assumptions", document, name)   # a key only CLEAR's own plan has

    def test_a_scenario_with_anything_planned_has_its_pairs_and_its_mutations(self):
        for name in NAMES:
            if name in EMPTY:
                continue
            found = expect(name)
            with self.subTest(scenario=name):
                self.assertGreaterEqual(len(found["before"]), 5)
                rows = found["mutation"]
                self.assertTrue(8 <= len(rows) <= 10, len(rows))
                self.assertGreaterEqual(len({r["expect"] for r in rows}), 5)

    def test_every_before_pair_is_a_pair_the_plan_holds_and_the_reverse_is_not(self):
        for name in NAMES:
            made = planned(name)[0]
            before = scenarios.reach(made)
            for a, b in expect(name).get("before", ()):
                self.assertIn(a, before[b], (name, a, b))
                self.assertNotIn(b, before[a], (name, a, b))


class Example(unittest.TestCase):
    def test_the_plan_that_describe_gives_to_lint_and_handover_is_what_the_planner_makes_today(self):
        # regenerate it with: hardenplan plan --from <scenario>/clear-plan.json --as-of 2026-12-06 --json > <scenario>/harden-plan.json
        base = folder("hunt-outcome-only")
        code, out, _ = run("plan", "--from", str(base / "clear-plan.json"), "--as-of", "2026-12-06", "--json")
        self.assertEqual(code, 0)
        self.assertEqual((base / "harden-plan.json").read_text(encoding="utf-8"), out)


class Said(unittest.TestCase):
    def test_hostile_handover_exits_3_with_every_planted_text_withheld(self):
        made, lines, code = planned("hostile-handover")
        self.assertEqual(code, 3)
        from attackharden import render
        shown = render.markdown(made) + json.dumps(made, ensure_ascii=False)
        planted = expect("hostile-handover")["withheld"]
        self.assertGreaterEqual(len(planted), 5)
        for text in planted:
            self.assertNotIn(text, shown)
        self.assertGreaterEqual(shown.count("[withheld:"), len(planted))
        self.assertEqual(sorted(r["target"] for r in made["incomplete"]),
                         ["M9999", "ghost-measure@device:zz-9", "harden[3]", "harden[4]"])
        self.assertTrue(render.markdown(made).startswith("# INCOMPLETE PLAN"))

    def test_hunt_outcome_only_plans_no_measure_and_its_one_temporary_measure_is_owned(self):
        made, _, code = planned("hunt-outcome-only")
        self.assertEqual((code, made["measures"]), (0, []))
        self.assertEqual(len(made["normalize"]), 1)
        row = made["normalize"][0]
        self.assertEqual(row["owner"], "system-owner")
        self.assertIn(row["decision"], {d["id"] for d in made["decisions"]})
        self.assertEqual(len(made["if_confirmed"]), 4)

    def test_identity_no_foothold_says_the_response_returned_to_the_hunt(self):
        made, _, _ = planned("identity-no-foothold")
        self.assertTrue(made["input"]["return_to_hunt"])
        question = next(d for d in made["decisions"] if d["id"] == "decision:scope")["question"]
        self.assertIn("the hunt is not finished", question)

    def test_overdue_critical_is_overdue_and_halved(self):
        made, _, _ = planned("overdue-critical")
        self.assertTrue(all(r["overdue"] for r in made["normalize"]))
        self.assertEqual({r["subject"]: r["due_in_days"] for r in made["normalize"]},
                         {"block-endpoint@endpoint:203.0.113.45": 3, "disable-account@user:svc.batch": 7,
                          "isolate-host@device:srv-ex-07": 3})
        self.assertTrue(all(s["gate"] == "two-person" for s in made["steps"] if s["action_effect"] != "read-only"))


class Fails(unittest.TestCase):
    """The runner says what is wrong, and does not pass what it cannot read."""

    def made(self, name, change):
        data = tmp() / "data"
        shutil.copytree(DATA, data)
        path = data / "scenarios" / name / "expect.toml"
        path.write_text(change(path.read_text(encoding="utf-8")), encoding="utf-8")
        library = Library(data)
        from attackharden import danger, rules
        return scenarios.run(library, rules.load(data), danger.load(data), name)

    def test_a_step_that_is_not_there_fails(self):
        out = self.made("phished-workstation", lambda t: t.replace('include = [', 'include = [\n  "apply-pilot@M4242",', 1))
        self.assertEqual(len(out), 1)
        self.assertIn("apply-pilot@M4242", out[0])

    def test_a_before_pair_the_wrong_way_round_fails(self):
        out = self.made("phished-workstation", lambda t: t.replace('before = [', 'before = [\n  ["apply-pilot@M1032", "decision:input"],', 1))
        self.assertTrue(out and "before:" in out[0])

    def test_a_mutation_that_changes_nothing_is_not_refused(self):
        out = self.made("empty-handover", lambda t: t + '\n[[mutation]]\nop = "set"\npath = ["as_of"]\nvalue = "2026-12-06"\nexpect = "I02"\n')
        self.assertEqual(len(out), 1)
        self.assertIn("does not refuse", out[0])

    def test_a_mutation_that_names_another_invariant_fails(self):
        out = self.made("empty-handover", lambda t: t.replace('expect = "I27"', 'expect = "I05"'))
        self.assertTrue(out and "is not I05" in out[0])

    def test_a_wrong_exit_fails(self):
        out = self.made("empty-handover", lambda t: t.replace("exit = 0", "exit = 3"))
        self.assertTrue(out and out[0].startswith("empty-handover: exit 0, not 3"))

    def test_an_unreadable_scenario_is_a_line_not_a_crash(self):
        self.assertEqual(scenarios.run(LIBRARY, RULES, SCREEN, "no-such-one"), ["no-such-one: the scenario's files cannot be read"])
        self.assertEqual(scenarios.run(LIBRARY, RULES, SCREEN, "../x"), ["../x: no scenario has that name"])


class Surroundings(unittest.TestCase):
    def test_the_same_bytes_from_fresh_processes_under_other_surroundings(self):
        elsewhere = tmp()
        for name in NAMES:
            seen = set()
            for env in ({"PYTHONHASHSEED": "0"}, {"PYTHONHASHSEED": "random", "TZ": "Pacific/Kiritimati", "LC_ALL": "tr_TR.UTF-8"}):
                code, out, _ = run("plan", "--from", str(folder(name) / "clear-plan.json"), "--as-of", "2026-12-06", "--json",
                                   env=env, cwd=elsewhere)
                self.assertIn(code, (0, 3), name)
                seen.add(out)
            self.assertEqual(len(seen), 1, name)
