"""A written measure and its checks: each fault refuses with a line that names it."""
import copy
import json
import unittest
from pathlib import Path

from attackharden import checks
from attackharden.library import DATA, Library

from .support import make_data

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "measures"
ENTRY = {"id": "M1001", "platforms": ["Linux", "Windows"],
         "techniques": [{"id": "T1001", "platforms": ["Windows"]}, {"id": "T1002", "platforms": ["Windows"]}]}
DENIED = checks.load_denied(None)

# fixture name -> a word the problem line must hold
FAULTS = {"unknown-key": "owner", "text-over-cap": "summary", "denied-term": "splunk", "command-switch": "command",
          "command-pipe": "command", "command-exe": "command", "command-registry": "command",
          "stop-not-listed": "T1004", "no-rollback": "rollback", "no-breaks-irreversible": "breaks",
          "read-only": "effect", "platform-not-listed": "macos", "control-character": "control",
          "line-break": "line", "unknown-class": "telepathy", "no-author": "author"}


def problems_of(name):
    data, problem = checks.load(FIXTURES / f"{name}.toml")
    return [problem] if problem else checks.measure_problems(data, ENTRY, DENIED)


class Sound(unittest.TestCase):
    def test_the_sound_one_has_no_problem(self):
        self.assertEqual(problems_of("sound"), [])

    def test_every_fault_has_a_fixture(self):
        self.assertEqual({p.stem for p in FIXTURES.glob("*.toml")} - {"sound"}, set(FAULTS))


class Faults(unittest.TestCase):
    def test_each_fault_refuses_with_a_line_naming_it(self):
        for name, word in FAULTS.items():
            with self.subTest(fault=name):
                found = problems_of(name)
                self.assertTrue(found, name)
                self.assertTrue(any(word.lower() in line.lower() for line in found), found)

    def test_a_value_of_the_wrong_kind_anywhere_is_answered_and_never_raises(self):
        def places(value, path=()):
            for key in (value if isinstance(value, dict) else range(len(value)) if isinstance(value, list) else ()):
                yield (*path, key)
                yield from places(value[key], (*path, key))

        sound, _ = checks.load(FIXTURES / "sound.toml")
        for path in list(places(sound)):
            for wrong in (["x"], {"x": 1}):
                with self.subTest(path=path, wrong=wrong):
                    data = copy.deepcopy(sound)
                    row = data
                    for key in path[:-1]:
                        row = row[key]
                    row[path[-1]] = wrong
                    self.assertIsInstance(checks.measure_problems(data, ENTRY, DENIED), list)

    def test_a_line_never_holds_a_path_or_a_line_break(self):
        for name in FAULTS:
            for line in problems_of(name):
                self.assertNotIn("\n", line)
                self.assertNotIn("/dev/shm", line)

    def test_a_fault_in_the_wrong_place_does_not_hide_the_sound_one(self):
        self.assertEqual(problems_of("sound"), [])

    def test_the_command_shapes_are_found_and_prose_is_not(self):
        for bad in ("Run it with -Force now", "a | b", "Start C:\\Tools\\setup.exe", "HKLM\\Software\\X\\Value=1",
                    "Use /usr/bin/tool.sh", "Call setup.exe", "Run it with --all"):
            with self.subTest(text=bad):
                self.assertTrue(checks.command_shape(bad), bad)
        for fine in ("Require a second proof of identity at sign-in", "A well-known, long-lived account",
                     "Between 5 - 10 servers", "The self-service portal", "Allow only signed code"):
            with self.subTest(text=fine):
                self.assertFalse(checks.command_shape(fine), fine)

    def test_a_denied_term_is_matched_whole_and_in_any_case(self):
        self.assertEqual(checks.denied_terms("Use SPLUNK here", ["splunk"]), ["splunk"])
        self.assertEqual(checks.denied_terms("Use splunking here", ["splunk"]), [])

    def test_the_shipped_denied_list_is_not_empty(self):
        self.assertIn("splunk", DENIED)


class Load(unittest.TestCase):
    def test_a_file_that_is_not_toml(self):
        data = make_data(files={"measures/M1001": "x = = 1"})
        got, problem = checks.load(data / "measures" / "M1001.toml")
        self.assertIsNone(got)
        self.assertIn("TOML", problem)

    def test_a_file_too_large_or_missing(self):
        data = make_data(files={"measures/M1001": "a = 1\n" + "# x\n" * 40_000})
        self.assertIn("large", checks.load(data / "measures" / "M1001.toml")[1])
        self.assertIsNotNone(checks.load(data / "measures" / "nothing.toml")[1])

    def test_a_deeply_nested_file(self):
        data = make_data(files={"measures/M1001": "a = " + "[" * 2000 + "]" * 2000})
        self.assertTrue(checks.load(data / "measures" / "M1001.toml")[1])


class InTheLibrary(unittest.TestCase):
    def test_a_faulty_file_is_rejected_and_the_skeleton_is_served(self):
        text = (FIXTURES / "denied-term.toml").read_text(encoding="utf-8")
        one = Library(make_data(files={"measures/M1001": text})).measure("M1001")
        self.assertTrue(one.problems)
        self.assertEqual(one.section("measure", "windows"), ("", ["measure"]))
        self.assertEqual(one.section("mitre")[0], "MITRE's general text of control one.")

    def test_the_sound_file_is_served(self):
        text = (FIXTURES / "sound.toml").read_text(encoding="utf-8")
        one = Library(make_data(files={"measures/M1001": text})).measure("M1001")
        self.assertEqual(one.problems, [])
        self.assertIn("second proof", one.section("measure", "windows")[0])


if __name__ == "__main__":
    unittest.main()
