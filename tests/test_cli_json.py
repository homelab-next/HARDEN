"""The command line by ID: library-answer/1."""
import json
import os
import unittest
from pathlib import Path

from .support import REPO, make_data, run, tmp

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "measures"
CLASSES = '[mitigation.M1001]\nclasses = ["auth-path"]\napprover = "identity-admin"\n'


def answer(*args, **kw):
    code, out, err = run(*args, **kw)
    return code, json.loads(out), err


class Get(unittest.TestCase):
    def test_get_is_an_answer(self):
        code, found, _ = answer("get", "M1032", "--section", "mitre", "--json")
        self.assertEqual(code, 0)
        self.assertEqual((found["schema"], found["library"], found["command"], found["ok"], found["private"]),
                         ("library-answer/1", "harden", "get", True, False))
        self.assertEqual(found["trust"]["scope"], "platform")
        self.assertEqual(set(found["trust"]["status"].values()), {"drafted"})
        self.assertEqual(sorted(found["data"]), ["id", "missing", "platform", "section", "text", "title"])
        self.assertTrue(found["data"]["text"])

    def test_the_failures(self):
        code, found, _ = answer("get", "M9999", "--json")
        self.assertEqual((code, found["ok"], found["error"]["code"]), (2, False, "unknown-id"))
        self.assertIsInstance(found["error"]["nearest"], list)
        code, found, _ = answer("get", "M1O32", "--json")
        self.assertEqual(found["error"]["nearest"][0], "M1032")
        self.assertEqual(answer("get", "M1032", "--section", "nope", "--json")[1]["error"]["code"], "unknown-section")
        self.assertEqual(answer("get", "M1032", "--platform", "plan9", "--json")[1]["error"]["code"],
                         "unknown-platform")

    def test_an_unknown_flag_is_refused_and_repeats_no_typed_value(self):
        code, found, _ = answer("get", "M1032", "--json", "--frobnicate=secretvalue")
        self.assertEqual((code, found["error"]["code"]), (2, "unknown-argument"))
        self.assertNotIn("secretvalue", json.dumps(found))
        code, found, _ = answer("--json", "nonsense")
        self.assertEqual((code, found["error"]["code"]), (2, "unknown-argument"))

    def test_a_data_folder_makes_the_answer_private(self):
        data = make_data(classes=CLASSES)
        code, found, _ = answer("list", "--json", "--data", str(data))
        self.assertEqual((code, found["private"], found["data"]["total"]), (0, True, 3))
        self.assertNotIn(str(data), json.dumps(found))


class Others(unittest.TestCase):
    def test_list(self):
        code, found, _ = answer("list", "--technique", "T1021.001", "--json")
        self.assertIn("M1032", [i["id"] for i in found["data"]["items"]])
        self.assertEqual(found["data"]["more"], 0)
        item = next(i for i in found["data"]["items"] if i["id"] == "M1032")
        self.assertEqual(set(item["status"].values()), {"drafted"})

    def test_gaps_lists_every_measure_with_nothing_written(self):
        code, found, _ = answer("gaps", "--json")
        self.assertEqual(found["data"]["total"], 2)
        self.assertEqual([i["id"] for i in found["data"]["items"]], ["M1055", "M1056"])
        data = make_data(files={"measures/M1001": (FIXTURES / "sound.toml").read_text(encoding="utf-8")},
                         classes=CLASSES)
        code, found, _ = answer("gaps", "--json", "--data", str(data))
        self.assertEqual([i["id"] for i in found["data"]["items"]], ["M1002", "M1003"])

    def test_hash(self):
        code, found, _ = answer("hash", "M1032", "--json")
        self.assertRegex(found["data"]["sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(answer("hash", "M9999", "--json")[0], 2)

    def test_check_with_a_faulty_fixture_names_the_id(self):
        data = make_data(files={"measures/M1001": (FIXTURES / "command-pipe.toml").read_text(encoding="utf-8")},
                         classes=CLASSES)
        code, found, _ = answer("check", "--json", "--data", str(data))
        self.assertEqual((code, found["error"]["code"]), (1, "rejected"))
        self.assertTrue(all(p.startswith("M1001: ") for p in found["error"]["problems"]))
        code, found, _ = answer("check", "--json")
        self.assertEqual((code, found["data"]["problems"]), (0, []))


class Clean(unittest.TestCase):
    CASES = [("get", "M1032", "--json"), ("get", "M9999", "--json"), ("list", "--json"), ("gaps", "--json"),
             ("hash", "M1032", "--json"), ("check", "--json"), ("get", "M1032", "--bogus", "--json")]

    def test_no_traceback_home_or_working_directory(self):
        elsewhere = tmp()
        for argv in self.CASES:
            code, out, err = run(*argv, cwd=elsewhere)
            for text in (out, err):
                self.assertNotIn("Traceback", text)
                self.assertNotIn(str(Path.home()), text)
                self.assertNotIn(str(elsewhere), text)
                self.assertNotIn(str(REPO), text)

    def test_an_internal_error_prints_no_traceback_unless_asked(self):
        import contextlib
        import io
        import os
        from unittest import mock
        from attackharden import cli
        for flag, shown in ((None, False), ("1", True)):
            err = io.StringIO()
            env = {"HARDENPLAN_DEBUG": flag} if flag else {}
            with mock.patch.dict(os.environ, env), mock.patch.dict(cli.RUNNERS, {"list": mock.Mock(side_effect=OSError("x"))}), \
                    contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                code = cli.main(["list"])
            self.assertEqual(code, 1)
            self.assertEqual("Traceback" in err.getvalue(), shown, err.getvalue())
            self.assertNotIn(str(REPO), err.getvalue() if not shown else "")

    def test_the_same_bytes_under_another_environment(self):
        other = {"TZ": "Pacific/Kiritimati", "LC_ALL": "C", "LANG": "C", "PYTHONHASHSEED": "7", "HOME": str(tmp())}
        for argv in self.CASES:
            self.assertEqual(run(*argv), run(*argv, env=other, cwd=tmp()), argv)


if __name__ == "__main__":
    unittest.main()
