"""The library by ID: items, sections and hashes."""
import json
import os
import unittest
from pathlib import Path

from attackharden.library import DATA, Library
from attackharden.model import UnknownId, UnknownPlatform, UnknownSection

from .support import make_data, tmp

CLASSES = '''author = "writer"

[mitigation.M1001]
classes = ["auth-path"]
approver = "identity-admin"

[mitigation.M1002]
classes = ["maintenance"]
approver = "system-owner"
'''
WRITTEN = '''author = "person:a"
summary = "Do the first control on every server."
effect = "changes"
[platform.windows]
measure = "Turn the first control on."
prereq = "A list of servers."
breaks = "Old clients."
reversible = "yes"
rollback = "Turn it off again."
verify = "Ask a server."
residual = "Servers off the list."
'''


class Items(unittest.TestCase):
    def setUp(self):
        self.lib = Library(make_data(classes=CLASSES))

    def test_every_id_is_there_in_order(self):
        self.assertEqual(self.lib.ids(), ("M1001", "M1002", "M1003"))

    def test_the_package_has_every_live_mitigation(self):
        self.assertEqual(len(Library(DATA).ids()), 44)
        self.assertEqual(Library(DATA).attack_version, "20.1")

    def test_an_unknown_id_raises_and_the_nearest_is_offered(self):
        with self.assertRaises(UnknownId):
            self.lib.measure("M9999")
        with self.assertRaises(KeyError):
            self.lib.measure("M9999")
        self.assertEqual(self.lib.nearest("M1OO1")[0], "M1001")
        self.assertEqual(Library(DATA).nearest("M1O32")[0], "M1032")

    def test_another_spelling_is_unknown(self):
        for text in ("m1001", " M1001", "M1001 ", "M01001", ""):
            with self.assertRaises(UnknownId):
                self.lib.measure(text)

    def test_the_item(self):
        one = self.lib.measure("M1001")
        self.assertEqual((one.id, one.name), ("M1001", "Example Control One"))
        self.assertEqual(one.platforms, ("linux", "windows"))
        self.assertEqual([t["id"] for t in one.techniques], ["T1001", "T1002"])
        self.assertEqual((one.written, one.problems), (None, []))

    def test_the_versions_and_hashes_of_the_whole(self):
        self.assertEqual(self.lib.attack_version, "0.1")
        self.assertEqual(len(self.lib.content_sha256), 64)
        self.assertEqual(len(self.lib.rules_sha256), 64)


class Sections(unittest.TestCase):
    def setUp(self):
        self.lib = Library(make_data(classes=CLASSES))

    def test_mitre_is_mitres_text(self):
        text, missing = self.lib.measure("M1001").section("mitre")
        self.assertEqual((text, missing), ("MITRE's general text of control one.", []))

    def test_techniques_with_mitres_text_for_each(self):
        text, missing = self.lib.measure("M1001").section("techniques")
        self.assertEqual(missing, [])
        self.assertIn("T1001 Alpha Technique", text)
        self.assertIn("How control one stops technique two.", text)

    def test_techniques_of_one_platform(self):
        text, _ = self.lib.measure("M1001").section("techniques", "Windows")
        self.assertIn("T1001", text)
        text, _ = self.lib.measure("M1003").section("techniques", "linux")
        self.assertIn("T1003", text)

    def test_measure_at_skeleton_is_missing(self):
        one = self.lib.measure("M1001")
        self.assertEqual(one.section("measure", "windows"), ("", ["measure"]))
        self.assertEqual(one.section("measure"), ("", ["measure"]))
        for name in ("summary", "prereq", "breaks", "rollback", "verify", "residual", "d3fend", "csf", "sources"):
            self.assertEqual(one.section(name), ("", [name]))

    def test_an_unknown_section_or_platform_names_the_valid_ones(self):
        one = self.lib.measure("M1001")
        with self.assertRaises(UnknownSection) as raised:
            one.section("nope")
        self.assertIn("mitre", str(raised.exception))
        with self.assertRaises(UnknownPlatform) as raised:
            one.section("mitre", "macos")
        self.assertIn("windows", str(raised.exception))
        with self.assertRaises(ValueError):
            one.section("mitre", "macos")

    def test_a_written_measure_serves_its_sections(self):
        lib = Library(make_data(files={"measures/M1001": WRITTEN}, classes=CLASSES))
        one = lib.measure("M1001")
        self.assertEqual(one.written["author"], "person:a")
        self.assertEqual(one.section("measure", "windows"), ("Turn the first control on.", []))
        self.assertEqual(one.section("summary"), ("Do the first control on every server.", []))
        self.assertEqual(one.section("rollback", "windows")[0], "Turn it off again.")
        self.assertEqual(one.section("measure", "linux"), ("", ["measure"]))
        self.assertIn("windows", one.section("measure")[0])


class Hashes(unittest.TestCase):
    def sha(self, **kw):
        lib = Library(make_data(**kw))
        return {i: lib.measure(i).sha256 for i in lib.ids()}

    def test_a_change_of_the_written_file_moves_only_its_measure(self):
        before = self.sha(classes=CLASSES)
        after = self.sha(files={"measures/M1001": WRITTEN}, classes=CLASSES)
        self.assertNotEqual(before["M1001"], after["M1001"])
        self.assertEqual((before["M1002"], before["M1003"]), (after["M1002"], after["M1003"]))

    def test_a_change_of_the_classes_row_moves_only_its_measure(self):
        before = self.sha(classes=CLASSES)
        after = self.sha(classes=CLASSES.replace('["maintenance"]', '["cloud"]'))
        self.assertNotEqual(before["M1002"], after["M1002"])
        self.assertEqual((before["M1001"], before["M1003"]), (after["M1001"], after["M1003"]))

    def test_a_change_of_the_skeleton_moves_only_its_measure(self):
        data = make_data(classes=CLASSES)
        before = Library(data)
        path = data / "attack" / "M1003.json"
        entry = json.loads(path.read_text(encoding="utf-8"))
        entry["description"] += " More."
        path.write_text(json.dumps(entry), encoding="utf-8")
        after = Library(data)
        self.assertNotEqual(before.measure("M1003").sha256, after.measure("M1003").sha256)
        self.assertEqual(before.measure("M1001").sha256, after.measure("M1001").sha256)
        self.assertNotEqual(before.content_sha256, after.content_sha256)

    def test_the_hash_is_the_same_in_another_process_order(self):
        self.assertEqual(self.sha(classes=CLASSES), self.sha(classes=CLASSES))

    def test_the_rules_hash_follows_the_rules(self):
        a = Library(make_data(classes=CLASSES)).rules_sha256
        b = Library(make_data(classes=CLASSES + '\n[mitigation.M1003]\nclasses = ["auth-path"]\n')).rules_sha256
        self.assertNotEqual(a, b)
        # the hash is of the parsed content (design 8): white space and comments are no change
        self.assertEqual(a, Library(make_data(classes=CLASSES + "\n# a comment\n")).rules_sha256)


class Links(unittest.TestCase):
    def test_a_link_in_the_data_folder_is_not_followed(self):
        data = make_data(files={"measures/M1001": WRITTEN}, classes=CLASSES)
        outside = tmp() / "elsewhere.toml"
        outside.write_text(WRITTEN.replace("Turn the first", "Tampered"), encoding="utf-8")
        (data / "measures" / "M1001.toml").unlink()
        os.symlink(outside, data / "measures" / "M1001.toml")
        one = Library(data).measure("M1001")
        self.assertIsNone(one.written)
        self.assertEqual(one.section("measure", "windows"), ("", ["measure"]))
        # a linked skeleton file is not a skeleton
        os.symlink(outside, data / "attack" / "M7777.json")
        self.assertNotIn("M7777", Library(data).ids())

    def test_a_bad_toml_is_a_problem_not_a_crash(self):
        one = Library(make_data(files={"measures/M1001": "author = = 1"}, classes=CLASSES)).measure("M1001")
        self.assertTrue(one.problems)
        self.assertEqual(one.section("measure"), ("", ["measure"]))


class Links(unittest.TestCase):
    def test_a_linked_measures_or_records_or_rules_folder_is_not_followed(self):
        for folder, name, text in (("measures", "M1001", WRITTEN), ("records", "M1001", '[[review]]\nverdict = "pass"\n'),
                                   ("rules", "classes", CLASSES)):
            with self.subTest(folder=folder):
                data = make_data()
                outside = tmp()
                (outside / f"{name}.toml").write_text(text, encoding="utf-8")
                if (data / folder).exists():
                    import shutil
                    shutil.rmtree(data / folder)
                os.symlink(outside, data / folder)
                library = Library(data)
                self.assertIsNone(library.measure("M1001").written)
                self.assertEqual(library.records("M1001"), {})
                self.assertEqual(library.rules, {})

    def test_a_linked_file_inside_a_real_folder_is_not_followed_either(self):
        data = make_data()
        outside = tmp() / "M1001.toml"
        outside.write_text(WRITTEN, encoding="utf-8")
        (data / "measures").mkdir()
        os.symlink(outside, data / "measures" / "M1001.toml")
        self.assertIsNone(Library(data).measure("M1001").written)


if __name__ == "__main__":
    unittest.main()
