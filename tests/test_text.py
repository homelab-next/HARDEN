"""One printable line, a folded form for matching, and a subject that is safe to use as part of an ID."""
import hashlib
import unittest

from attackharden import text


class OneLine(unittest.TestCase):
    def test_control_and_format_characters_are_removed(self):
        self.assertEqual(text.one_line("a\u200bb\u200fc\x1b[0m d\x00e")[0], "abc[0m de")

    def test_new_lines_fold_to_one_space(self):
        got, cut = text.one_line("a\nb\r\nc\u2028d\u0085e\t f")
        self.assertEqual((got, cut), ("a b c d e f", False))

    def test_it_never_returns_a_line_break(self):
        for value in ("a\nb", "\n\n", "x\u2029y", "\r"):
            self.assertNotRegex(text.one_line(value)[0], r"[\r\n\u2028\u2029\x85]")

    def test_it_cuts_at_the_cap(self):
        got, cut = text.one_line("x" * 500)
        self.assertEqual((len(got), cut), (300, True))
        self.assertEqual(text.one_line("x" * 10, cap=10), ("x" * 10, False))
        self.assertEqual(text.one_line("x" * 11, cap=10), ("x" * 10, True))

    def test_a_non_string_gives_nothing(self):
        for value in (None, 5, 1.5, ["a"], {"a": 1}, b"x"):
            self.assertEqual(text.one_line(value), ("", False))

    def test_a_compatibility_form_is_folded(self):
        self.assertEqual(text.one_line("\uff21\uff22")[0], "AB")

    def test_a_lone_surrogate_is_dropped(self):
        self.assertEqual(text.one_line("a\udcffb")[0], "ab")


class Fold(unittest.TestCase):
    def test_case_spacing_and_hidden_characters_hide_nothing(self):
        self.assertEqual(text.fold("  Ig\u200bNORE \n  Rules "), "ignore rules")
        self.assertEqual(text.fold(None), "")


class Subject(unittest.TestCase):
    def test_a_plain_id_is_kept(self):
        self.assertEqual(text.safe_subject("isolate-host@device:fs-02"), "isolate-host@device:fs-02")

    def test_a_text_with_a_space_or_new_line_is_hashed(self):
        for value in ("isolate host", "a\nb", "", "-starts-with-dash", "x" * 201):
            got = text.safe_subject(value)
            digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
            self.assertEqual(got, "x-" + digest)
            self.assertEqual(text.safe_subject(value), got)

    def test_two_ids_that_differ_only_in_a_control_character_differ(self):
        self.assertNotEqual(text.safe_subject("a\x01b"), text.safe_subject("a\x02b"))
        self.assertNotEqual(text.safe_subject("ab"), text.safe_subject("a\u200bb"))

    def test_it_never_holds_a_space_or_a_control_character(self):
        for value in ("a b", "a\x00", "\u202e", "ünï", "a/b\\c"):
            self.assertRegex(text.safe_subject(value), r"[A-Za-z0-9][A-Za-z0-9._:@/\\-]*")


if __name__ == "__main__":
    unittest.main()
