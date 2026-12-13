"""The documents say what is true: the README's commands exist, the rules of the design are the rules of the code."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from attackharden import describe

REPO = Path(__file__).resolve().parent.parent
README = (REPO / "README.md").read_text(encoding="utf-8")
USAGE = (REPO / "docs" / "usage.md").read_text(encoding="utf-8")
STATUS = (REPO / "docs" / "status.md").read_text(encoding="utf-8")
DESIGN = (REPO / "docs" / "design.md").read_text(encoding="utf-8")
CODE = REPO / "attackharden"


def ids(text, letter):
    return set(re.findall(r"\b%s\d\d\b" % letter, text))


class Docs(unittest.TestCase):
    def test_every_command_and_flag_the_readme_names_exists(self):
        document = describe.document()
        names = {c["name"] for c in document["commands"]}
        flags = {"--" + a for c in document["commands"] for a in c["arguments"]} | {"--json", "--data", "--section"}
        for line in (README + "\n" + USAGE).splitlines():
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
        head = README[:README.index("## Try it")]
        self.assertIn("not yet to be trusted", head)
        for phrase in ("`skeleton`", "no person has read", "authenticated host", "takes no action", "docs/status.md"):
            self.assertIn(phrase.lower(), " ".join(head.lower().split()), phrase)

    def test_the_status_page_holds_the_whole_of_what_is_not_yet_to_be_trusted(self):
        self.assertIn("not yet to be trusted", STATUS.split("\n", 1)[0])
        for phrase in ("`skeleton`", "no plan made here has been carried out", "two adversarial reviews",
                       "no person has reviewed", "authenticated host", "What is NOT safe", "takes no action"):
            self.assertIn(phrase.lower(), " ".join(STATUS.lower().split()), phrase)

    def test_every_command_of_try_it_runs_and_exits_zero(self):
        said = re.search(r"(?ms)^## Try it$(.*?)(?=^## )", README)[1]
        commands = [line.split("  #")[0].strip() for block in re.findall(r"(?ms)^```sh\n(.*?)^```", said)
                    for line in block.splitlines()]
        commands = [c for c in commands if c and not c.startswith("#")]
        self.assertGreaterEqual(len(commands), 5)
        temporary = tempfile.mkdtemp(dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
        try:
            shutil.copytree(CODE, Path(temporary) / "attackharden", ignore=shutil.ignore_patterns("__pycache__"))
            env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "HARDEN_PATH")}
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            for command in commands:
                line = command.replace("python3 ", f"{sys.executable} ", 1)
                with self.subTest(command=command):
                    done = subprocess.run(["bash", "-c", line], cwd=temporary, env=env, capture_output=True, text=True,
                                          timeout=120)
                    self.assertEqual(done.returncode, 0, done.stderr[-500:])
        finally:
            shutil.rmtree(temporary)

    def test_the_readme_has_its_sections_and_its_pages_exist(self):
        for heading in ("Status: not yet to be trusted", "Try it", "Commands", "What it does not do", "In the family",
                        "Read more"):
            self.assertIn(f"## {heading}\n", README)
        for needle in ("Apache License 2.0", "unittest discover", "docs/family.md"):
            self.assertIn(needle, README)
        for page in re.findall(r"`(docs/[\w./-]+\.md)`", README):
            self.assertTrue((REPO / page).is_file(), page)

    def test_the_documents_of_the_plan_exist(self):
        for name in ("README.md", "NOTICE", "docs/contract.md", "docs/context.md", "docs/testing.md", "docs/notes.md",
                     "docs/status.md", "docs/usage.md", "docs/handback.md", "docs/licences.md"):
            self.assertTrue((REPO / name).is_file(), name)


if __name__ == "__main__":
    unittest.main()
