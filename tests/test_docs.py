"""The documents say what is true: the README's commands exist, the rules of the design are the rules of the code."""
import re
import unittest
from pathlib import Path

from attackharden import describe

REPO = Path(__file__).resolve().parent.parent
README = (REPO / "README.md").read_text(encoding="utf-8")
DESIGN = (REPO / "docs" / "design.md").read_text(encoding="utf-8")
CODE = REPO / "attackharden"


def ids(text, letter):
    return set(re.findall(r"\b%s\d\d\b" % letter, text))


class Docs(unittest.TestCase):
    def test_every_command_and_flag_the_readme_names_exists(self):
        document = describe.document()
        names = {c["name"] for c in document["commands"]}
        flags = {"--" + a for c in document["commands"] for a in c["arguments"]} | {"--json", "--data", "--section"}
        for line in README.splitlines():
            found = re.search(r"python3 -m attackharden (\w+)", line)
            if found:
                self.assertIn(found.group(1), names, line)
                for flag in re.findall(r"(?<![\w-])--[a-z][a-z-]*", line):
                    self.assertIn(flag, flags, line)

    def test_every_rule_and_invariant_of_the_design_is_in_the_code_and_the_reverse(self):
        for letter, files in (("H", ["data/rules/order.toml", "lint.py"]), ("I", ["lint.py"])):
            in_design = ids(DESIGN, letter)
            in_code = set()
            for name in files:
                in_code |= ids((CODE / name).read_text(encoding="utf-8"), letter)
            self.assertEqual(sorted(in_design - in_code), [], letter + " in the design, not in the code")
            self.assertEqual(sorted(in_code - in_design), [], letter + " in the code, not in the design")

    def test_the_readme_says_first_what_is_not_yet_to_be_trusted(self):
        head = README[:README.index("## Use")]
        self.assertIn("not yet to be trusted", head)
        for phrase in ("`skeleton`", "no plan made here has been carried out", "two adversarial reviews",
                       "no person has reviewed", "authenticated host", "What is NOT safe", "takes no action"):
            self.assertIn(phrase.lower(), " ".join(head.lower().split()), phrase)

    def test_the_documents_of_the_plan_exist(self):
        for name in ("README.md", "NOTICE", "docs/contract.md", "docs/context.md", "docs/testing.md", "docs/notes.md"):
            self.assertTrue((REPO / name).is_file(), name)


if __name__ == "__main__":
    unittest.main()
