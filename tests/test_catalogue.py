"""The catalogue: every measure as a library-catalogue/1 snapshot."""
import json
import os
import re
import sys
import unittest
from pathlib import Path

from attackharden import catalogue, contract
from attackharden.library import DATA, Library

from .support import make_data, run

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "measures"
STRAT2TASK = Path(__file__).resolve().parent.parent.parent / "Strat2Task"
CLASSES = '[mitigation.M1001]\nclasses = ["auth-path"]\napprover = "identity-admin"\n'


# the two IDs with no written measure, the sections of a written one, and the platforms a written one leaves out
NOT_WRITTEN = ("M1055", "M1056")
SECTIONS = ["summary", "mitre", "techniques", "measure", "prereq", "breaks", "rollback", "verify", "residual"]
LEFT_OUT = {"M1013": ["pre"], "M1015": ["containers", "office suite"],
            "M1025": ["network devices", "office suite", "saas"], "M1042": ["pre"]}


class Build(unittest.TestCase):
    def setUp(self):
        self.found, self.rejected = catalogue.build(Library(DATA))

    def test_top_keys(self):
        self.assertEqual(sorted(self.found), ["content_sha256", "items", "library", "schema", "version", "vocab"])
        self.assertEqual((self.found["schema"], self.found["library"]), ("library-catalogue/1", "harden"))
        self.assertEqual(self.rejected, [])

    def test_taken_only_with_a_date(self):
        found, _ = catalogue.build(Library(DATA), "2026-12-06")
        self.assertEqual(found["taken"], "2026-12-06")
        self.assertEqual(found["content_sha256"], self.found["content_sha256"])
        with self.assertRaises(ValueError):
            catalogue.build(Library(DATA), "6 December")

    def test_content_hash_is_the_hash_without_itself_and_taken(self):
        body = {k: v for k, v in self.found.items() if k != "content_sha256"}
        self.assertEqual(contract.sha256(body), self.found["content_sha256"])

    def test_items(self):
        ids = [i["id"] for i in self.found["items"]]
        self.assertEqual(ids, sorted(set(ids)))
        self.assertEqual(len(ids), 44)
        for item in self.found["items"]:
            for key in ("id", "kind", "title", "sections", "status", "sha256", "action_effect"):
                self.assertIn(key, item)
            self.assertEqual(item["kind"], "measure")
            self.assertIn(item["action_effect"], ("changes", "destructive"))
            written = item["id"] not in NOT_WRITTEN
            self.assertEqual(item["sections"], SECTIONS if written else ["mitre", "techniques"], item["id"])
            self.assertRegex(item["sha256"], r"^[0-9a-f]{64}$")
            if written:
                self.assertEqual({p: w for p, w in item["status"].items() if w != "drafted"},
                                 dict.fromkeys(LEFT_OUT.get(item["id"], ()), "skeleton"), item["id"])
            else:
                self.assertEqual(set(item["status"].values()), {"external"}, item["id"])

    def test_a_rejected_measure_is_listed_as_rejected_and_reported(self):
        data = make_data(files={"measures/M1001": (FIXTURES / "denied-term.toml").read_text(encoding="utf-8")},
                         classes=CLASSES)
        found, rejected = catalogue.build(Library(data))
        self.assertEqual(rejected, ["M1001"])
        self.assertEqual([i["id"] for i in found["items"]], ["M1001", "M1002", "M1003"])
        self.assertEqual(set(found["items"][0]["status"].values()), {"rejected"})
        self.assertEqual(found["items"][0]["sections"], ["mitre", "techniques"])

    def test_a_written_measure_lists_its_sections(self):
        data = make_data(files={"measures/M1001": (FIXTURES / "sound.toml").read_text(encoding="utf-8")},
                         classes=CLASSES)
        found, rejected = catalogue.build(Library(data))
        item = found["items"][0]
        self.assertIn("measure", item["sections"])
        self.assertEqual(item["status"], {"linux": "skeleton", "windows": "drafted"})

    def test_a_destructive_measure_says_so(self):
        text = (FIXTURES / "sound.toml").read_text(encoding="utf-8").replace('effect = "changes"', 'effect = "destructive"')
        found, _ = catalogue.build(Library(make_data(files={"measures/M1001": text}, classes=CLASSES)))
        self.assertEqual(found["items"][0]["action_effect"], "destructive")

    def test_it_reads_no_record_but_the_statuses_and_holds_no_text(self):
        text = json.dumps(self.found)
        self.assertNotIn("MITRE's", text)
        self.assertEqual(len(text) < 200_000, True)


class Command(unittest.TestCase):
    def test_the_command(self):
        code, out, _ = run("catalogue", "--json")
        found = json.loads(out)
        self.assertEqual((code, found["schema"], len(found["items"])), (0, "library-catalogue/1", 44))
        self.assertNotIn("taken", found)
        self.assertEqual(json.loads(run("catalogue", "--json", "--date", "2026-12-06")[1])["taken"], "2026-12-06")

    def test_a_bad_date_exits_2_with_nothing_on_standard_output(self):
        code, out, err = run("catalogue", "--json", "--date", "yesterday")
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err)

    def test_exit_3_where_a_measure_is_rejected(self):
        data = make_data(files={"measures/M1001": (FIXTURES / "denied-term.toml").read_text(encoding="utf-8")},
                         classes=CLASSES)
        code, out, err = run("catalogue", "--json", "--data", str(data))
        self.assertEqual(code, 3)
        self.assertEqual(len(json.loads(out)["items"]), 3)
        self.assertIn("M1001", err)
        self.assertNotIn(str(data), err)

    def test_a_context_is_refused(self):
        code, out, err = run("catalogue", "--json", "--context", "somewhere")
        answer = json.loads(out)
        self.assertEqual((code, err, answer["ok"], answer["error"]["code"]), (1, "", False, "rejected"))
        self.assertIn("public", answer["error"]["message"])
        code, out, _ = run("catalogue", "--json", env={"FAMILY_PRIVATE_DIR": "/nonexistent"})
        self.assertEqual(code, 0)

    def test_a_date_must_be_a_real_day(self):
        for bad in ("2026-13-45", "2026-02-30", "2025-02-29", "2026-00-10", "0000-01-01"):
            with self.subTest(date=bad):
                self.assertEqual(run("catalogue", "--json", "--date", bad)[0], 2)
        for good in ("2026-12-06", "2024-02-29"):
            self.assertEqual(run("catalogue", "--json", "--date", good)[0], 0)

    def test_a_rejected_measure_keeps_the_cautious_effect(self):
        bad = (FIXTURES / "no-rollback.toml").read_text(encoding="utf-8")
        data = make_data(files={"measures/M1001": bad}, classes=CLASSES)
        found, rejected = catalogue.build(Library(data))
        self.assertEqual(rejected, ["M1001"])
        self.assertEqual({i["id"]: i["action_effect"] for i in found["items"]}["M1001"], "destructive")

    def test_strat2task_accepts_it(self):
        if not STRAT2TASK.is_dir():
            self.skipTest("Strat2Task is not beside this repository")
        sys.dont_write_bytecode = True
        sys.path.insert(0, str(STRAT2TASK))
        try:
            from strat2task import catalogue as theirs
        finally:
            sys.path.remove(str(STRAT2TASK))
        self.assertEqual(theirs.problems(catalogue.build(Library(DATA))[0]), [])


if __name__ == "__main__":
    unittest.main()
