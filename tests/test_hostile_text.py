"""A hostile bundle or data folder cannot forge a line, a status or a catalogue key."""
import json
import unittest

from attackharden import build, catalogue, cli, contract
from attackharden.library import DATA, Library

from .support import make_data, run, tmp
from .test_build import bundle, by_name

FORGED = "Real Name\nM1999 Forged | windows=reviewed‮"


class Build(unittest.TestCase):
    def test_a_name_is_one_printable_line(self):
        doc = bundle()
        by_name(doc, "Example Control One")["name"] = FORGED
        by_name(doc, "Alpha Technique")["name"] = "A\nstatus: reviewed​"
        found = build.skeleton(doc)["M1001"]
        self.assertEqual(found["name"], "Real Name M1999 Forged | windows=reviewed")
        self.assertEqual(found["techniques"][0]["name"], "A status: reviewed")

    def test_a_platform_a_technique_id_or_a_tactic_that_is_not_plain_is_refused(self):
        for mutate in (lambda d: by_name(d, "Alpha Technique").update(x_mitre_platforms=["Win dows\nstatus: reviewed"]),
                       lambda d: by_name(d, "Alpha Technique")["external_references"][0].update(external_id="T../../etc"),
                       lambda d: by_name(d, "Alpha Technique")["kill_chain_phases"][0].update(phase_name="a\nb")):
            doc = bundle()
            mutate(doc)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                build.skeleton(doc)

    def test_the_command_refuses_the_hostile_file_even_with_repin(self):
        doc = bundle()
        by_name(doc, "Alpha Technique")["x_mitre_platforms"] = ["Win dows\nstatus: reviewed"]
        folder = tmp()
        source = folder / "hostile.json"
        source.write_text(json.dumps(doc), encoding="utf-8")
        code, _, _ = run("--source", str(source), "--out", str(folder / "out"), "--repin", module="attackharden.build")
        self.assertEqual(code, 2)
        self.assertFalse((folder / "out").exists())


class Served(unittest.TestCase):
    def hostile(self):
        data = make_data()
        path = data / "attack" / "M1001.json"
        entry = json.loads(path.read_text(encoding="utf-8"))
        entry["name"] = FORGED
        entry["platforms"] = ["Win dows\nstatus: reviewed", "Linux"]
        entry["techniques"][0]["id"] = "T../../etc"
        path.write_text(json.dumps(entry), encoding="utf-8")
        (data / "attack" / "M1002.json").write_text("{not json", encoding="utf-8")
        return data

    def test_a_hostile_skeleton_is_refused_and_reported_not_served(self):
        library = Library(self.hostile())
        self.assertNotIn("M1001", library.ids())
        self.assertNotIn("M1002", library.ids())
        found = cli.problems_of(library)
        self.assertTrue(any(p.startswith("attack: M1001:") for p in found), found)
        self.assertTrue(any(p.startswith("attack: M1002:") for p in found), found)
        self.assertTrue(all("\\n" not in p and "\\u202e" not in p for p in found))

    def test_no_output_holds_a_forged_line_or_a_hidden_character(self):
        data = self.hostile()
        for args in (("list",), ("list", "--json"), ("get", "M1003"), ("catalogue",), ("check",)):
            _, out, err = run(*args, "--data", str(data))
            with self.subTest(args=args):
                self.assertNotIn("M1999", out + err)
                self.assertNotIn("‮", out + err)

    def test_the_catalogue_has_only_known_keys_and_plain_status_keys(self):
        found, _ = catalogue.build(Library(DATA))
        self.assertEqual(set(found), {"schema", "library", "version", "items", "vocab", "content_sha256"})
        for item in found["items"]:
            self.assertEqual(set(item), {"id", "kind", "title", "sections", "status", "sha256", "action_effect"})
            for platform in item["status"]:
                self.assertRegex(platform, r"[a-z0-9][a-z0-9 ._/-]*")

    def test_the_plain_filter_removes_format_characters(self):
        self.assertEqual(contract._plain("a‮b​c\nd\te"), "a b c\nd\te")


if __name__ == "__main__":
    unittest.main()
