"""The gate of a step is computed from its labels, and no flag, word or order ever makes one weaker."""
import itertools
import unittest

from attackharden import gates
from attackharden.model import EFFECTS, GATES, REVERSIBLE, SEVERITIES

FLAGS = ("lockout", "lift", "defaulted", "withheld")


def rank(word):
    return GATES.index(word)


class Of(unittest.TestCase):
    def test_read_only_is_none(self):
        self.assertEqual(gates.of("read-only", "yes"), "none")

    def test_a_reversible_change_is_approve(self):
        self.assertEqual(gates.of("changes", "yes"), "approve")

    def test_partly_no_destructive_and_the_unknown_are_two_person(self):
        for effect, reversible in (("changes", "partly"), ("changes", "no"), ("destructive", "yes"),
                                   ("destructive", "no"), ("harmless", "yes"), ("changes", "maybe"),
                                   ("read-only", "maybe"), (None, "yes"), ("changes", None)):
            with self.subTest(effect=effect, reversible=reversible):
                self.assertEqual(gates.of(effect, reversible), "two-person")

    def test_each_flag_alone_is_two_person(self):
        for flag in FLAGS:
            with self.subTest(flag=flag):
                self.assertEqual(gates.of("changes", "yes", **{flag: True}), "two-person")
        for word in ("HIGH", "CRITICAL", "SEV-0", "", None):
            with self.subTest(severity=word):
                self.assertEqual(gates.of("changes", "yes", severity=word), "two-person")
        for word in ("LOW", "MODERATE"):
            self.assertEqual(gates.of("changes", "yes", severity=word), "approve")

    def test_no_argument_makes_any_result_weaker(self):
        severities = (*SEVERITIES, "unknown", None)
        for effect, reversible in itertools.product((*EFFECTS, "x"), (*REVERSIBLE, "x")):
            base = rank(gates.of(effect, reversible))
            for flags in itertools.product((False, True), repeat=len(FLAGS)):
                for severity in severities:
                    got = gates.of(effect, reversible, severity=severity, **dict(zip(FLAGS, flags)))
                    self.assertIn(got, GATES)
                    self.assertGreaterEqual(rank(got), base, (effect, reversible, flags, severity))

    def test_a_flag_never_turns_a_stricter_flag_off(self):
        for effect, reversible in itertools.product(EFFECTS, REVERSIBLE):
            for flags in itertools.product((False, True), repeat=len(FLAGS)):
                lower = gates.of(effect, reversible, **dict(zip(FLAGS, flags)))
                for i in range(len(FLAGS)):
                    more = list(flags)
                    more[i] = True
                    self.assertGreaterEqual(rank(gates.of(effect, reversible, **dict(zip(FLAGS, more)))), rank(lower))


class Stricter(unittest.TestCase):
    def test_the_stricter_of_two(self):
        self.assertEqual(gates.stricter("none", "approve"), "approve")
        self.assertEqual(gates.stricter("two-person", "none"), "two-person")
        self.assertEqual(gates.stricter("none", "none"), "none")

    def test_an_unknown_word_is_two_person(self):
        self.assertEqual(gates.stricter("approve", "whatever"), "two-person")
        self.assertEqual(gates.stricter("whatever", "none"), "two-person")
        self.assertEqual(gates.stricter(None, "none"), "two-person")
