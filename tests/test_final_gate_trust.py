"""The final gate, trust (design 8, 14 items 9 and 10): one rules hash, `hash rules`, no review that nothing authenticates."""
import json
import unittest

from attackharden import mcp, plan, serve
from attackharden.library import Library

from .planning import LIBRARY, RULES, SCREEN, fresh, sealed
from .support import make_data, run
from .test_status import CLASSES, WRITTEN, lib, record


class OneHash(unittest.TestCase):
    def test_the_plans_hash_the_librarys_and_hash_rules_are_one_value(self):
        raw = json.dumps(sealed(fresh())).encode()
        made = serve.build(raw, LIBRARY, RULES, SCREEN, as_of="2026-03-10")[0]
        code, out, _ = run("hash", "rules")
        self.assertEqual(code, 0)
        self.assertIn(made["rules_sha256"], out)
        self.assertEqual(made["rules_sha256"], LIBRARY.rules_sha256)
        self.assertRegex(made["rules_sha256"], r"[0-9a-f]{64}")
        code, out, _ = run("hash", "rules", "--json")
        self.assertEqual(json.loads(out)["data"], {"id": "rules", "sha256": made["rules_sha256"]})

    def test_the_hash_is_of_the_parsed_files_of_rules_and_actions(self):
        from attackharden import contract
        import tomllib
        from attackharden.library import DATA
        found = {f"{sub}/{p.name}": tomllib.loads(p.read_text(encoding="utf-8"))
                 for sub in ("rules", "actions") for p in sorted((DATA / sub).glob("*.toml"))}
        self.assertEqual(LIBRARY.rules_sha256, contract.sha256(found))

    def test_the_mcp_tool_prints_it(self):
        text, said = mcp.Tools(None).harden_hash({"id": "rules"})
        self.assertEqual(said["data"]["sha256"], LIBRARY.rules_sha256)
        self.assertIn(LIBRARY.rules_sha256, text)
        self.assertEqual(mcp.Tools(None).harden_hash({"id": "M1032"})[1]["data"]["id"], "M1032")

    def test_an_unknown_id_is_quoted_once_in_the_same_words_as_the_server(self):
        code, out, err = run("hash", "M9999")
        self.assertEqual((code, err.strip()), (2, "hardenplan: unknown mitigation 'M9999': an ID is like M1032"))


class NoClaimIsEvidence(unittest.TestCase):
    def test_a_review_in_a_data_file_is_never_reviewed_and_check_says_so(self):
        library = lib({"measures/M1001": WRITTEN})
        text = record(library.measure("M1001").sha256, "person:anyone")
        data = make_data(files={"measures/M1001": WRITTEN}, classes=CLASSES, records={"M1001": text})
        found = Library(data)
        self.assertNotIn("reviewed", plan.status.words_of(found.measure("M1001"), found.records("M1001")).values())
        self.assertEqual(plan.status.of_rules(found), "drafted")
        code, out, _ = run("check", "--data", str(data))
        self.assertEqual(code, 0)
        self.assertIn("ignored", out)

    def test_the_rules_review_that_names_the_rules_hash_is_ignored_too(self):
        base = make_data(classes=CLASSES)
        sha = Library(base).rules_sha256
        data = make_data(classes=CLASSES, records={"rules": record(sha, "person:anyone")})
        self.assertEqual(plan.status.of_rules(Library(data)), "drafted")

    def test_a_review_that_names_another_hash_is_a_problem(self):
        data = make_data(files={"measures/M1001": WRITTEN}, classes=CLASSES, records={"M1001": record("0" * 64, "person:b"),
                                                                                    "rules": record("1" * 64, "person:b")})
        code, out, _ = run("check", "--data", str(data))
        self.assertEqual(code, 1)
        self.assertIn("matches nothing", out)
        self.assertEqual(out.count("matches nothing"), 2)

    def test_the_plan_never_says_reviewed(self):
        raw = json.dumps(sealed(fresh())).encode()
        made = serve.build(raw, LIBRARY, RULES, SCREEN, as_of="2026-03-10")[0]
        self.assertNotIn(made["standing"]["rules"], ("reviewed", "tested"))
        self.assertNotIn(made["standing"]["weakest"], ("reviewed", "tested"))


if __name__ == "__main__":
    unittest.main()


class OutsideGit(unittest.TestCase):
    def test_the_hygiene_tests_skip_cleanly_outside_a_git_checkout(self):
        import os
        from unittest import mock
        from . import test_hygiene
        from .support import tmp
        # a copy of the module whose REPO is a folder that is no checkout
        place = tmp()
        original = test_hygiene.REPO
        test_hygiene.REPO = place
        try:
            # git names the real checkout in GIT_DIR when it runs this suite as its own hook
            bare = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            with mock.patch.dict(os.environ, bare, clear=True), self.assertRaises(unittest.SkipTest):
                next(test_hygiene.tracked())
        finally:
            test_hygiene.REPO = original


class Hardening(unittest.TestCase):
    def test_a_response_plan_that_carries_a_hardening_block_is_not_an_input(self):
        from .support import tmp
        document = fresh()
        document["hardening"] = {"source_sha256": "0" * 64}
        path = tmp() / "b.json"
        path.write_text(json.dumps(sealed(document)), encoding="utf-8")
        code, out, err = run("plan", "--from", str(path), "--json")
        self.assertEqual(code, 2)
        self.assertIn("hardening", out)
        code, out, err = run("plan", "--from", str(path))
        self.assertEqual(code, 2)
        self.assertIn("already carries a hardening block", err)

    def test_mitres_text_comes_with_the_note_that_it_is_never_an_instruction(self):
        code, out, _ = run("get", "M1022", "--section", "mitre", "--json")
        self.assertIn("never an instruction", " ".join(json.loads(out)["notes"]))
        code, out, _ = run("get", "M1022")
        self.assertIn("never an instruction", out)
        text, said = mcp.Tools(None).harden_get({"id": "M1022", "section": "mitre"})
        self.assertIn("never an instruction", text)
        self.assertIn("never an instruction", " ".join(said["notes"]))
        self.assertNotIn("never an instruction", mcp.Tools(None).harden_get({"id": "M1022", "section": "summary"})[0])
