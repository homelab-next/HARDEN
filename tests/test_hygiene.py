"""Nothing in the repository may name a real address, a home folder or an e-mail address."""
import ipaddress
import re
import subprocess
import unittest
from pathlib import Path

from attackharden import checks

REPO = Path(__file__).resolve().parent.parent
ADDRESS = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d]|\.\d)")
HOME = re.compile(r"/home/[A-Za-z_][\w.-]*|/Users/[A-Za-z_][\w.-]*|/root\b|(?<![\w.])~/|[A-Za-z]:\\+Users\\+[\w.-]+",
                  re.I)
HOSTNAME = re.compile(r"(?<![\w-])[A-Za-z0-9][A-Za-z0-9-]*\.(?:internal|lan|local|corp|intranet)(?![\w-])", re.I)
IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f:]{3,45}(?:%\w+)?(?![\w:])")
DOCUMENTATION_V6 = ipaddress.ip_network("2001:db8::/32")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}")
DOCUMENTATION = {(192, 0, 2), (198, 51, 100), (203, 0, 113)}
# this file and the one that holds the same probes
PROBES = ("tests/test_hygiene.py",)
# the test that shows a home path is refused names one on purpose
HOME_PROBES = PROBES + ("tests/test_build.py",)
# MITRE's own text names `~/` generically (a shell history file): that is not a person's folder
MITRE = "attackharden/data/attack/"


def allowed(parts):
    return parts[0] == 127 or set(parts) <= {0} or set(parts) <= {255} or tuple(parts[:3]) in DOCUMENTATION


def private_v6(text):
    """The IPv6 addresses in the text that are not loopback, unspecified or in the documentation range."""
    found = []
    for token in IPV6.findall(text):
        try:
            address = ipaddress.IPv6Address(token.split("%")[0])
        except ValueError:
            continue
        if address not in DOCUMENTATION_V6 and not address.is_loopback and not address.is_unspecified:
            found.append(token)
    return found


def tracked():
    try:
        out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=REPO, capture_output=True, text=True,
                             check=True)
    except (OSError, subprocess.CalledProcessError):
        raise unittest.SkipTest("the hygiene tests list the tracked files, and this is not a git checkout") from None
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
        hits = [name for name, text in tracked() if name not in HOME_PROBES and HOME.search(
            text.replace("~/", "") if name.startswith(MITRE) else text)]
        self.assertEqual(hits, [])

    def test_no_ipv6_address_outside_the_documentation_range(self):
        self.assertEqual([name for name, text in tracked() if name not in PROBES and private_v6(text)], [])

    def test_no_internal_host_name(self):
        self.assertEqual([name for name, text in tracked() if name not in PROBES and HOSTNAME.search(text)], [])

    def test_no_command_shape_in_data_but_mitres_own_text(self):
        # data/attack/ is MITRE's text as it is: it holds command lines (icacls, chmod) and product names, and is
        # served as information, never as a step. The scenarios are inputs: an invented response plan holds the names of
        # programs, and the hostile one plants command lines on purpose (its expect.toml names them to check they are
        # withheld). The danger table is the screen itself: its rows name the shapes (design 6.1) and the words they hold.
        # Everything else under data/ is ours and holds none.
        hits = []
        for name, text in tracked():
            if name.startswith("attackharden/data/") and not name.startswith(("attackharden/data/attack/",
                                                                              "attackharden/data/scenarios/")) \
                    and name != "attackharden/data/rules/danger.toml":
                for number, line in enumerate(text.splitlines(), 1):
                    if not line.lstrip().startswith("#") and checks.command_shape(line.split("=", 1)[-1]):
                        hits.append(f"{name}:{number}")
        self.assertEqual(hits, [])

    def test_no_email_address(self):
        self.assertEqual([name for name, text in tracked() if name not in PROBES and EMAIL.search(text)], [])

    def test_mitres_notice_is_in_the_notice_and_the_licences_page(self):
        for name in ("NOTICE", "docs/licences.md"):
            text = (REPO / name).read_text(encoding="utf-8")
            for part in ("Enterprise 20.1", "https://attack.mitre.org", "Copyright 2015-2026, The MITRE Corporation",
                         "This work is reproduced and distributed with the permission of The MITRE Corporation.",
                         "non-exclusive, royalty-free license"):
                with self.subTest(file=name, part=part):
                    self.assertIn(part, text)

    def test_the_readme_names_the_mitre_source_and_the_page_of_the_notice(self):
        text = (REPO / "README.md").read_text(encoding="utf-8")
        for part in ("Enterprise 20.1", "https://attack.mitre.org", "docs/licences.md"):
            self.assertIn(part, text)

    def test_the_readme_says_what_cannot_be_trusted(self):
        head = "\n".join((REPO / "README.md").read_text(encoding="utf-8").splitlines()[:25]).casefold()
        for part in ("skeleton", "nothing is reviewed", "draft", "never an instruction", "takes no action"):
            with self.subTest(part=part):
                self.assertIn(part, head)

    def test_the_probes_are_caught(self):
        self.assertTrue(ADDRESS.search("host " + ".".join(["10", "1", "2", "3"]) + " here") and not allowed([10, 1, 2, 3]))
        self.assertTrue(allowed([203, 0, 113, 9]) and allowed([127, 0, 0, 1]))
        self.assertTrue(HOME.search("/" + "home/someone/x") and HOME.search("/Users/someone/x"))
        self.assertTrue(EMAIL.search("a.b@example.org"))
        for bad in ("/home/someone", "C:\\Users\\someone", "c:\\\\users\\\\someone", "/root/x", "cd ~/work", "/root"):
            self.assertTrue(HOME.search(bad), bad)
        self.assertFalse(HOME.search("a/b~/c") or HOME.search("the root cause"))
        self.assertEqual(private_v6("at fe80::1%eth0 and 2001:db8::5 and ::1 and 2a02:1234:5678::9 and 12:30:45"),
                         ["fe80::1%eth0", "2a02:1234:5678::9"])
        for bad in ("db.internal", "nas.lan", "host.local", "a-b.corp"):
            self.assertTrue(HOSTNAME.search(bad), bad)
        self.assertFalse(HOSTNAME.search("a local copy"))
        self.assertTrue(checks.command_shape("run it | sort") and checks.command_shape("chmod -R 750 x"))


if __name__ == "__main__":
    unittest.main()
