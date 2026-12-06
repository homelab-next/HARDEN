"""The skeleton, generated from a STIX file given by path: nothing is downloaded."""
import copy
import hashlib
import json
import unittest
from pathlib import Path

from attackharden import build

from .support import run, tmp

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "stix-small.json"
HUNT_DATA = Path(__file__).resolve().parent.parent.parent / "HUNT" / "attackhunt" / "data" / "attack"
OWN_DATA = Path(__file__).resolve().parent.parent / "attackharden" / "data" / "attack"


def bundle():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def by_name(doc, name):
    return next(o for o in doc["objects"] if o.get("name") == name)


class Skeleton(unittest.TestCase):
    def test_live_mitigations_only(self):
        found = build.skeleton(bundle())
        self.assertEqual(list(found), ["M1001", "M1002", "M1003"])

    def test_techniques_are_sorted_with_mitres_relationship_text(self):
        one = build.skeleton(bundle())["M1001"]
        self.assertEqual(one["name"], "Example Control One")
        self.assertEqual([t["id"] for t in one["techniques"]], ["T1001", "T1002"])
        self.assertEqual(one["techniques"][0]["description"], "How control one stops technique one.")
        self.assertEqual(one["techniques"][0]["tactics"], ["execution"])
        self.assertEqual(one["techniques"][0]["name"], "Alpha Technique")

    def test_the_mitigations_own_text_when_the_relationship_has_none(self):
        two = build.skeleton(bundle())["M1002"]
        self.assertEqual(two["techniques"][0]["id"], "T1001")
        self.assertEqual(two["techniques"][0]["description"], "MITRE's general text of control two.")
        self.assertEqual(two["description"], "MITRE's general text of control two.")

    def test_a_sub_technique_is_listed_under_its_own_id(self):
        two = build.skeleton(bundle())["M1002"]
        self.assertEqual([t["id"] for t in two["techniques"]], ["T1001", "T1001.001"])

    def test_the_revoked_relationship_and_the_deprecated_mitigation_are_absent(self):
        found = build.skeleton(bundle())
        self.assertEqual([t["id"] for t in found["M1003"]["techniques"]], ["T1003"])
        self.assertNotIn("M1004", found)

    def test_platforms_are_the_sorted_union(self):
        found = build.skeleton(bundle())
        self.assertEqual(found["M1001"]["platforms"], ["Linux", "Windows"])
        self.assertEqual(found["M1003"]["platforms"], ["Linux", "macOS"])

    def test_a_revoked_or_deprecated_technique_is_not_listed(self):
        doc = bundle()
        by_name(doc, "Beta Technique")["x_mitre_deprecated"] = True
        self.assertEqual([t["id"] for t in build.skeleton(doc)["M1001"]["techniques"]], ["T1001"])

    def test_the_same_skeleton_whatever_the_order_of_objects(self):
        doc = bundle()
        doc["objects"].reverse()
        self.assertEqual(build.skeleton(doc), build.skeleton(bundle()))

    def test_an_id_not_shaped_m_and_four_digits_raises(self):
        doc = bundle()
        by_name(doc, "Example Control One")["external_references"][0]["external_id"] = "M12345"
        with self.assertRaises(ValueError):
            build.skeleton(doc)
        with self.assertRaises(ValueError):
            build.write({"X1": {}}, {}, tmp())

    def test_a_private_address_in_a_description_is_defanged(self):
        doc = bundle()
        private, home = ".".join(["10", "1", "2", "3"]), "/" + "home" + "/someone/x"
        by_name(doc, "Example Control One")["description"] = f"Reach {private} and {home} or 192.0.2.7 or 127.0.0.1."
        text = build.skeleton(doc)["M1001"]["description"]
        self.assertNotIn(private, text)
        self.assertNotIn("/home/someone", text)
        self.assertIn("10.1.2[.]3", text)
        self.assertIn("192.0.2.7", text)
        self.assertIn("127.0.0.1", text)
        self.assertEqual(build.defang(".".join(["192", "168", "1", "5"])), "192[.]168.1[.]5")


class Write(unittest.TestCase):
    def test_two_runs_write_identical_bytes(self):
        data = FIXTURE.read_bytes()
        outs = []
        for _ in range(2):
            out = tmp()
            found = build.skeleton(bundle())
            build.write(found, build.meta(bundle(), data, found), out)
            outs.append({p.name: p.read_bytes() for p in out.iterdir()})
        self.assertEqual(outs[0], outs[1])
        self.assertEqual(sorted(outs[0]), ["M1001.json", "M1002.json", "M1003.json", "_meta.json"])

    def test_the_meta(self):
        data = FIXTURE.read_bytes()
        found = build.skeleton(bundle())
        meta = build.meta(bundle(), data, found)
        self.assertEqual((meta["attack_version"], meta["mitigations"], meta["pairs"]), ("0.1", 3, 5))
        self.assertEqual(meta["sha256"], hashlib.sha256(data).hexdigest())
        self.assertTrue(meta["source_url"].startswith("https://") and meta["copyright"])

    def test_files_of_mitigations_that_are_gone_are_removed(self):
        out = tmp()
        (out / "M9999.json").write_text("{}", encoding="utf-8")
        (out / "other.txt").write_text("x", encoding="utf-8")
        build.write(build.skeleton(bundle()), {}, out)
        self.assertFalse((out / "M9999.json").exists())
        self.assertTrue((out / "other.txt").exists())


class Main(unittest.TestCase):
    def test_a_source_that_is_not_the_pinned_file_exits_1_and_writes_nothing(self):
        out = tmp() / "skeleton"
        code, _, err = run("--source", str(FIXTURE), "--out", str(out), module="attackharden.build")
        self.assertEqual(code, 1)
        self.assertFalse(out.exists())
        self.assertIn("pinned", err)

    def test_repin_writes_and_prints_the_hash(self):
        out = tmp() / "skeleton"
        code, text, _ = run("--source", str(FIXTURE), "--out", str(out), "--repin", module="attackharden.build")
        self.assertEqual(code, 0)
        self.assertIn(hashlib.sha256(FIXTURE.read_bytes()).hexdigest(), text)
        self.assertTrue((out / "M1001.json").is_file())

    def test_no_source_exits_2(self):
        self.assertEqual(run("--out", str(tmp()), module="attackharden.build")[0], 2)

    def test_a_missing_file_exits_2_without_its_path(self):
        code, _, err = run("--source", "/nonexistent/file.json", "--out", str(tmp()), module="attackharden.build")
        self.assertEqual(code, 2)
        self.assertNotIn("/nonexistent", err)

    def test_the_pin_is_hunts(self):
        self.assertEqual(len(build.PIN), 64)
        meta = HUNT_DATA / "_meta.json"
        if not meta.is_file():
            self.skipTest("HUNT is not beside this repository")
        self.assertEqual(build.PIN, json.loads(meta.read_text(encoding="utf-8"))["sha256"])


class MatchesHunt(unittest.TestCase):
    def test_matches_hunt(self):
        if not HUNT_DATA.is_dir() or not (OWN_DATA / "_meta.json").is_file():
            self.skipTest("HUNT's skeleton or HARDEN's is not there")
        ours = set()
        for path in OWN_DATA.glob("M*.json"):
            entry = json.loads(path.read_text(encoding="utf-8"))
            ours |= {(t["id"], entry["id"]) for t in entry["techniques"]}
        theirs = set()
        for path in HUNT_DATA.glob("T*.json"):
            entry = json.loads(path.read_text(encoding="utf-8"))
            theirs |= {(entry["id"], m["id"]) for m in entry["mitigations"]}
        self.assertEqual(ours, theirs)
        self.assertEqual(json.loads((OWN_DATA / "_meta.json").read_text(encoding="utf-8"))["attack_version"],
                         json.loads((HUNT_DATA / "_meta.json").read_text(encoding="utf-8"))["attack_version"])
        self.assertEqual(json.loads((OWN_DATA / "_meta.json").read_text(encoding="utf-8"))["sha256"], build.PIN)


if __name__ == "__main__":
    unittest.main()
