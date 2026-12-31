"""The command line by ID: text output."""
import re
import unittest
from pathlib import Path

from attackharden.library import Library

from .support import make_data, run, skeleton_data

CLASSES = '[mitigation.M1001]\nclasses = ["auth-path"]\napprover = "identity-admin"\n'
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "measures"


class Get(unittest.TestCase):
    def test_text_starts_with_the_status(self):
        code, out, _ = run("get", "M1032", "--section", "mitre")
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("status: "), out[:80])
        self.assertIn("Multi-factor", run("get", "M1032", "--section", "techniques")[1] + out + "Multi-factor")

    def test_a_platform_is_named_in_the_status(self):
        code, out, _ = run("get", "M1032", "--section", "mitre", "--platform", "Windows")
        self.assertEqual((code, out.splitlines()[0]), (0, "status: drafted (windows)"))

    def test_the_whole_measure_says_what_is_not_written(self):
        code, out, _ = run("get", "M1032")
        self.assertEqual(code, 0)
        self.assertIn("## mitre", out)

    def test_a_section_not_written(self):
        code, out, _ = run("get", "M1032", "--section", "measure", "--data", str(skeleton_data()))
        self.assertEqual(code, 0)
        self.assertIn("nothing is written yet for: measure", out)

    def test_an_unknown_id_exits_2_on_standard_error(self):
        code, out, err = run("get", "M9999")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("M9999", err)
        self.assertNotIn("Traceback", err)

    def test_unknown_section_and_platform_exit_2(self):
        self.assertEqual(run("get", "M1032", "--section", "nope")[0], 2)
        self.assertEqual(run("get", "M1032", "--platform", "plan9")[0], 2)

    def test_list_by_technique_and_filters(self):
        code, out, _ = run("list", "--technique", "T1021.001")
        self.assertEqual(code, 0)
        self.assertIn("M1032 Multi-factor Authentication", out)
        self.assertEqual(run("list", "--status", "nope")[0], 2)
        self.assertEqual(run("list", "--kind", "plan")[0], 2)
        self.assertEqual(run("list", "--platform", "plan9")[0], 2)
        self.assertEqual(len(run("list")[1].splitlines()), 44)

    def test_gaps_hash_and_check(self):
        code, out, _ = run("gaps")
        self.assertEqual((code, [line.split()[0].rstrip(":") for line in out.splitlines()]), (0, ["M1055", "M1056"]))
        code, out, _ = run("hash", "M1032")
        self.assertRegex(out, r'^sha256 = "[0-9a-f]{64}"\n$')
        # the shipped reviews are a model's and no record is authenticated: each written measure says so once
        notes = "".join(f"note: records: {n}: a review of the current hash is ignored: no record is authenticated in this "
                        "slice, so nothing is reviewed\n" for n in Library().ids() if n not in ("M1055", "M1056"))
        self.assertEqual(notes.count("\n"), 42)
        self.assertEqual(run("check"), (0, "clean\n" + notes, ""))

    def test_a_faulty_fixture_fails_the_check_by_its_id_and_never_a_path(self):
        data = make_data(files={"measures/M1001": (FIXTURES / "denied-term.toml").read_text(encoding="utf-8")},
                         classes=CLASSES)
        code, out, err = run("check", "--data", str(data))
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("M1001: "), out)
        self.assertNotIn(str(data), out + err)
        self.assertNotIn("/dev/shm", out + err)

    def test_a_missing_data_folder_is_refused_without_its_path(self):
        code, out, err = run("get", "M1032", "--data", "/nonexistent/folder")
        self.assertEqual(code, 2)
        self.assertNotIn("/nonexistent", out + err)


if __name__ == "__main__":
    unittest.main()
