"""Nothing in the repository may name a real address, a home folder or an e-mail address."""
import re
import subprocess
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ADDRESS = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d]|\.\d)")
HOME = re.compile(r"/home/[a-z][a-z0-9_-]*/|/Users/[A-Za-z][A-Za-z0-9_-]*/")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}")
DOCUMENTATION = {(192, 0, 2), (198, 51, 100), (203, 0, 113)}
# this file and the one that holds the same probes
PROBES = ("tests/test_hygiene.py",)


def allowed(parts):
    return parts[0] == 127 or set(parts) <= {0} or set(parts) <= {255} or tuple(parts[:3]) in DOCUMENTATION


def tracked():
    out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=REPO, capture_output=True, text=True,
                         check=True)
    for name in out.stdout.splitlines():
        path = REPO / name
        data = path.read_bytes() if path.is_file() else b""
        if b"\0" not in data:
            yield name, data.decode("utf-8", "replace")


class Hygiene(unittest.TestCase):
    def test_no_address_outside_loopback_and_the_documentation_ranges(self):
        hits = []
        for name, text in tracked():
            if name in PROBES:
                continue
            for number, line in enumerate(text.splitlines(), 1):
                for found in ADDRESS.finditer(line):
                    parts = [int(p) for p in found.groups()]
                    if all(p <= 255 for p in parts) and not allowed(parts):
                        hits.append(f"{name}:{number}")
        self.assertEqual(hits, [])

    def test_no_home_folder(self):
        self.assertEqual([name for name, text in tracked() if name not in PROBES and HOME.search(text)], [])

    def test_no_email_address(self):
        self.assertEqual([name for name, text in tracked() if name not in PROBES and EMAIL.search(text)], [])

    def test_mitres_notice_is_in_the_notice_and_the_readme(self):
        for name in ("NOTICE", "README.md"):
            text = (REPO / name).read_text(encoding="utf-8")
            for part in ("Enterprise 20.1", "https://attack.mitre.org", "Copyright 2015-2026, The MITRE Corporation",
                         "This work is reproduced and distributed with the permission of The MITRE Corporation.",
                         "non-exclusive, royalty-free license"):
                with self.subTest(file=name, part=part):
                    self.assertIn(part, text)

    def test_the_readme_says_what_cannot_be_trusted(self):
        head = "\n".join((REPO / "README.md").read_text(encoding="utf-8").splitlines()[:25]).casefold()
        for part in ("skeleton", "nothing is reviewed", "draft", "never an instruction", "takes no action"):
            with self.subTest(part=part):
                self.assertIn(part, head)

    def test_the_probes_are_caught(self):
        self.assertTrue(ADDRESS.search("host " + ".".join(["10", "1", "2", "3"]) + " here") and not allowed([10, 1, 2, 3]))
        self.assertTrue(allowed([203, 0, 113, 9]) and allowed([127, 0, 0, 1]))
        self.assertTrue(HOME.search("/home/someone/x") and HOME.search("/Users/someone/x"))
        self.assertTrue(EMAIL.search("a.b@example.org"))


if __name__ == "__main__":
    unittest.main()
