"""The shipped classes table: drafted content, lock-out-capable where MITRE's own text describes an access change."""
import re
import tomllib
import unittest

from attackharden import cli, status
from attackharden.library import DATA, Library
from attackharden.model import LOCKOUT

from .support import make_data

TEXT = (DATA / "rules" / "classes.toml").read_text(encoding="utf-8")
TABLE = tomllib.loads(TEXT)["mitigation"]
ACCESS = ("M1022", "M1024", "M1028", "M1042", "M1046", "M1025", "M1057", "M1041")


class ClassesTable(unittest.TestCase):
    def test_every_row_says_it_is_drafted(self):
        self.assertEqual(len(TABLE), 44)
        for number, row in TABLE.items():
            with self.subTest(number=number):
                self.assertEqual(row.get("status"), "drafted")

    def test_the_header_says_it_is_drafted_content_for_a_person_to_review(self):
        head = TEXT.split("[mitigation.", 1)[0].casefold()
        self.assertIn("drafted content", head)
        self.assertIn("no person has reviewed", head)

    def test_where_mitres_text_describes_an_access_change_the_class_can_lock_out(self):
        for number in ACCESS:
            with self.subTest(number=number):
                self.assertTrue(set(TABLE[number]["classes"]) & set(LOCKOUT))

    def test_each_of_them_cites_the_mitre_text_it_rests_on(self):
        for number in ACCESS:
            with self.subTest(number=number):
                self.assertRegex(TEXT, r"# MITRE: [^\n]+\n\[mitigation\.%s\]" % number)


def problems(classes):
    return cli.problems_of(Library(make_data(classes=classes)))


ROW = '[mitigation.M1001]\nclasses = %s\napprover = "%s"\n'


class TheTableIsChecked(unittest.TestCase):
    def test_the_shipped_table_is_clean(self):
        self.assertEqual(cli.problems_of(Library(DATA)), [])

    def test_each_break_in_the_table_is_reported(self):
        for name, text in {
            "empty list": ROW % ("[]", "system-owner"),
            "no classes key": '[mitigation.M1001]\napprover = "system-owner"\n',
            "a string": ROW % ('"not-no-measure"', "system-owner"),
            "not toml": "this is = = not toml [",
            "a top-level key": 'author = "x"\nowner = "y"\n',
            "rows not a table": 'mitigation = "x"\n',
            "approver does not fit": ROW % ('["auth-path"]', "hr"),
            "unknown approver": ROW % ('["auth-path"]', "nobody"),
            "no-measure mixed": ROW % ('["no-measure", "auth-path"]', "system-owner"),
            "people mixed": ROW % ('["people", "network-path"]', "system-owner"),
            "a typed status": ROW % ('["auth-path"]', "identity-admin") + 'status = "reviewed"\n',
            "an unknown key": ROW % ('["auth-path"]', "identity-admin") + 'note = "x"\n',
        }.items():
            with self.subTest(case=name):
                self.assertTrue(problems(text), name)

    def test_a_sound_row_is_clean(self):
        self.assertEqual(problems(ROW % ('["auth-path", "network-path"]', "network-admin")), [])
        self.assertEqual(problems(ROW % ('["maintenance"]', "system-owner") + 'status = "drafted"\n'), [])


class External(unittest.TestCase):
    def of(self, classes, files=None):
        library = Library(make_data(files=files, classes=ROW % (classes, "system-owner")))
        return status.of(library.measure("M1001"), "windows", {})

    def test_external_only_for_exactly_no_measure(self):
        self.assertEqual(self.of('["no-measure"]'), "external")
        for classes in ('"not-no-measure"', '"no-measure"', '["no-measure", "auth-path"]', '["no-measure", "no-measure"]',
                        '["x-no-measure"]', "[]"):
            with self.subTest(classes=classes):
                self.assertEqual(self.of(classes), "skeleton")

    def test_a_rejected_file_is_never_above_rejected(self):
        bad = 'author = "person:a"\nsummary = "Install splunk now."\n'
        self.assertEqual(self.of('["no-measure"]', {"measures/M1001": bad}), "rejected")


if __name__ == "__main__":
    unittest.main()
