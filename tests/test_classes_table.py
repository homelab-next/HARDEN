"""The shipped classes table: drafted content, lock-out-capable where MITRE's own text describes an access change."""
import re
import tomllib
import unittest

from attackharden.library import DATA
from attackharden.model import LOCKOUT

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


if __name__ == "__main__":
    unittest.main()
