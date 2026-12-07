"""Computed status: from records that name a hash, never typed."""
import unittest

from attackharden import status
from attackharden.library import DATA, Library

from .support import make_data

CLASSES = '''[mitigation.M1001]
classes = ["auth-path"]
approver = "identity-admin"

[mitigation.M1003]
classes = ["no-measure"]
approver = "system-owner"
'''
WRITTEN = '''author = "person:a"
[platform.windows]
measure = "Turn the first control on."
verify = "Ask a server."
reversible = "yes"
rollback = "Turn it off again."
'''
BAD = WRITTEN.replace("Turn the first", "Install splunk, turn the first")


def record(sha, reviewer, verdict="pass"):
    return f'[[review]]\nsha256 = "{sha}"\nreviewer = "{reviewer}"\ndate = "2026-12-01"\nverdict = "{verdict}"\n'


def lib(files=None, records=None):
    return Library(make_data(files=files, classes=CLASSES, records=records))


class Of(unittest.TestCase):
    def test_no_file_is_skeleton(self):
        m = lib().measure("M1001")
        self.assertEqual(status.of(m, "windows", {}), "skeleton")

    def test_no_measure_is_external(self):
        m = lib().measure("M1003")
        self.assertEqual(status.of(m, "linux", {}), "external")

    def test_a_file_that_fails_is_rejected_everywhere(self):
        m = lib({"measures/M1001": BAD}).measure("M1001")
        self.assertEqual(status.words_of(m, {}), {"linux": "rejected", "windows": "rejected"})

    def test_a_sound_file_is_drafted_on_the_platform_it_covers(self):
        m = lib({"measures/M1001": WRITTEN}).measure("M1001")
        self.assertEqual(status.words_of(m, {}), {"linux": "skeleton", "windows": "drafted"})

    def reviewed(self, reviewer, extra=""):
        library = lib({"measures/M1001": WRITTEN})
        m = library.measure("M1001")
        text = record(m.sha256, reviewer) + extra
        records = {"M1001": text}
        library = lib({"measures/M1001": WRITTEN}, records)
        return status.of(library.measure("M1001"), "windows", library.records("M1001"), {"M1001"}), library

    def test_a_passing_review_by_another_person_is_reviewed_only_where_the_caller_authenticated_it(self):
        self.assertEqual(self.reviewed("person:b")[0], "reviewed")
        library = self.reviewed("person:b")[1]
        for given in ((), {"M1002"}, {"rules"}):
            self.assertEqual(status.of(library.measure("M1001"), "windows", library.records("M1001"), given), "drafted")
        self.assertEqual(status.of(library.measure("M1001"), "windows", library.records("M1001")), "drafted")
        self.assertNotIn("reviewed", status.words_of(library.measure("M1001"), library.records("M1001")).values())

    def test_the_author_a_model_or_a_bare_name_do_not_count(self):
        for who in ("person:a", "person: A ", "PERSON:a", "model:x", "somebody", "person:", "person:!!"):
            with self.subTest(who=who):
                self.assertEqual(self.reviewed(who)[0], "drafted")

    def test_a_fail_written_after_the_pass_decides(self):
        m = lib({"measures/M1001": WRITTEN}).measure("M1001")
        text = record(m.sha256, "person:b") + record(m.sha256, "person:c", "fail")
        library = lib({"measures/M1001": WRITTEN}, {"M1001": text})
        self.assertEqual(status.of(library.measure("M1001"), "windows", library.records("M1001")), "drafted")

    def test_a_persons_fail_is_not_cancelled_by_a_pass_that_does_not_count(self):
        m = lib({"measures/M1001": WRITTEN}).measure("M1001")
        base = record(m.sha256, "person:b") + record(m.sha256, "person:c", "fail")
        for later, word in (("person:a", "drafted"), ("model:x", "drafted"), ("x", "drafted"), ("person:C", "drafted"),
                            ("person:d", "reviewed")):
            with self.subTest(later=later):
                text = base + record(m.sha256, later)
                library = lib({"measures/M1001": WRITTEN}, {"M1001": text})
                self.assertEqual(status.of(library.measure("M1001"), "windows", library.records("M1001"), {"M1001"}), word)

    def test_a_later_fail_by_anyone_decides(self):
        m = lib({"measures/M1001": WRITTEN}).measure("M1001")
        text = record(m.sha256, "person:b") + record(m.sha256, "model:x", "fail")
        library = lib({"measures/M1001": WRITTEN}, {"M1001": text})
        self.assertEqual(status.of(library.measure("M1001"), "windows", library.records("M1001")), "drafted")

    def test_a_review_of_another_hash_is_drafted(self):
        text = record("0" * 64, "person:b")
        library = lib({"measures/M1001": WRITTEN}, {"M1001": text})
        self.assertEqual(status.of(library.measure("M1001"), "windows", library.records("M1001")), "drafted")

    def test_nothing_gives_tested(self):
        text = record(lib({"measures/M1001": WRITTEN}).measure("M1001").sha256, "person:b")
        text += '[[test]]\nsha256 = "x"\nverdict = "pass"\n'
        library = lib({"measures/M1001": WRITTEN}, {"M1001": text})
        self.assertNotIn("tested", status.words_of(library.measure("M1001"), library.records("M1001")).values())


class Words(unittest.TestCase):
    def test_tier(self):
        self.assertEqual([status.tier(w) for w in ("skeleton", "external", "rejected", "drafted", "reviewed", "tested")],
                         ["none", "none", "none", "draft", "checked", "proven"])
        self.assertEqual(status.tier("anything-else"), "none")
        self.assertEqual(status.tier(None), "none")

    def test_weakest(self):
        self.assertEqual(status.weakest({"a": "reviewed", "b": "skeleton"}), "skeleton")
        self.assertEqual(status.weakest({"a": "reviewed", "b": "drafted"}), "drafted")
        self.assertEqual(status.weakest({"a": "unheard-of", "b": "reviewed"}), "unheard-of")
        self.assertEqual(status.weakest({}), "skeleton")

    def test_the_rules_status(self):
        self.assertEqual(status.of_rules(Library(DATA)), "drafted")
        self.assertEqual(status.of_rules(Library(make_data())), "skeleton")


if __name__ == "__main__":
    unittest.main()
