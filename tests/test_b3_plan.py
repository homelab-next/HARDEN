"""Review B3, the planner side (design 1.2, 1.3, 3.3 and 13): what the plan holds where the response plan is large,
hostile or silent about a lift, and what an adoption, a wait and a cut scope add."""
import json
import unittest

from attackharden import serve

from .planning import LIBRARY, RULES, SCREEN, fresh, graph, sealed, step

BLOCK = "block-endpoint@endpoint:updates.example.net"
TARGET = "endpoint:updates.example.net"


def serving(document):
    return serve.build(json.dumps(sealed(document)).encode(), LIBRARY, RULES, SCREEN, as_of="2026-03-10")


def row(made, subject):
    return next(r for r in made["normalize"] if r["subject"] == subject)


class Adopt(unittest.TestCase):
    def setUp(self):
        self.made, _, self.code = serving(fresh())
        self.graph = graph(self.made)

    def test_an_adoption_is_verified_before_its_owner_is_recorded(self):
        for r in self.made["normalize"]:
            x = r["subject"]
            verify, adopt = step(self.made, f"verify-adopt@{x}"), step(self.made, f"adopt@{x}")
            self.assertEqual(verify["after"], [f"adopt@{x}"])
            self.assertEqual(verify["only_if"], adopt["only_if"])
            self.assertEqual((verify["action_effect"], verify["gate"], verify["phase"]), ("read-only", "none", "verify"))
            self.assertIn(f"verify-adopt@{x}", step(self.made, f"record-owner@{x}")["after"])

    def test_on_the_default_answers_the_owner_is_recorded_and_the_plan_hands_over(self):
        self.assertEqual(self.code, 0)
        x = BLOCK
        self.assertIn(f"decision:normalize:{x}", self.graph.ancestors(f"record-owner@{x}"))
        self.assertIn(f"record-owner@{x}", self.graph.ancestors("hand-over@plan"))


class Rows(unittest.TestCase):
    def setUp(self):
        self.made, _, _ = serving(fresh())

    def test_every_row_has_its_sorted_covering_measures_a_clear_lifted_one_too(self):
        for r in self.made["normalize"]:
            self.assertEqual(r["candidates"], sorted(r["candidates"]))
        lifted = [r for r in self.made["normalize"] if r["clear_lifts"]]
        self.assertTrue(lifted and all(r["candidates"] for r in lifted if r["target"] == "device:fs-02"))

    def test_the_wait_of_a_clear_lifted_row_is_its_covering_verifications(self):
        waits = {c["clear_step"]: c["wait_for"] for c in self.made["handover"]["clear"]}
        for r in self.made["normalize"]:
            want = sorted(f"verify-rollout@{n}" for n in r["candidates"]) if r["clear_lifts"] else []
            self.assertEqual(waits[r["clear_step"]], want)

    def test_the_stop_row_stands_where_a_wait_is_not_empty(self):
        self.assertIn({"when": "the response plan lifts a measure before what wait_for names is done", "halts": "that lift",
                       "then": "go back to the response"}, self.made["stop"])

    def test_every_incomplete_row_has_also(self):
        document = fresh()
        document["handover"]["temporary"].append("ghost@device:zz")
        made, _, code = serving(document)
        self.assertEqual(code, 3)
        self.assertTrue(made["incomplete"] and all(isinstance(r["also"], list) for r in made["incomplete"]))
        ghost = next(r for r in made["incomplete"] if r["target"] == "ghost@device:zz")
        self.assertEqual(ghost["lacks"], "no step of that ID is in the plan")
        self.assertIn("clear-step", ghost["also"])


class Lift(unittest.TestCase):
    def test_with_no_list_a_lift_step_of_clear_is_read_and_no_second_lift_is_planned(self):
        document = fresh()
        del document["handover"]["temporary_with_no_lift"]
        made, _, code = serving(document)
        self.assertEqual(code, 0)
        self.assertTrue(row(made, "isolate-host@device:fs-02")["clear_lifts"])
        self.assertFalse(any(s["id"] == "lift@isolate-host@device:fs-02" for s in made["steps"]))
        self.assertFalse(row(made, BLOCK)["clear_lifts"])
        self.assertTrue(any(s["id"] == f"lift@{BLOCK}" for s in made["steps"]))
        clear = next(c for c in made["handover"]["clear"] if c["clear_step"] == "isolate-host@device:fs-02")
        self.assertTrue(clear["wait_for"])

    def test_no_input_step_id_is_pasted_into_a_question(self):
        document = fresh()
        for s in document["steps"]:
            if s["id"] == "lift-isolation@device:fs-02":
                s["id"] = "lift-isolation@device:fs-02.example.sh"
        made, lines, code = serving(document)
        self.assertIn(code, (0, 3), lines)
        for d in made["decisions"]:
            self.assertNotIn("example.sh", d["question"])

    def test_an_empty_scope_covers_every_target(self):
        document = fresh()
        document["handover"]["harden"][0]["where"] = []
        made, _, code = serving(document)
        self.assertIn(code, (0, 3))
        measure = document["handover"]["harden"][0]["mitigation"]
        self.assertIn(measure, row(made, BLOCK)["candidates"])
        self.assertIn(f"verify-rollout@{measure}", graph(made).ancestors(f"lift@{BLOCK}"))

    def test_a_shared_step_id_takes_the_union_of_its_targets(self):
        document = fresh()
        other = dict(next(s for s in document["steps"] if s["id"] == BLOCK), target="device:ws-0142", title="other")
        document["steps"].append(other)
        made, _, code = serving(document)
        self.assertEqual(code, 3)
        shared = row(made, BLOCK)
        self.assertEqual(shared["target"], "")
        self.assertTrue({"M1025"} <= set(shared["candidates"]))           # a measure of ws-0142 alone


class Scope(unittest.TestCase):
    def cut(self, rows):
        document = fresh()
        document["handover"]["harden"] = rows
        return serving(document)

    def test_a_target_of_a_temporary_measure_is_kept_past_the_cap_and_its_lift_is_held(self):
        hosts = [f"device:h{i:05d}" for i in range(5000)] + [TARGET]
        made, _, code = self.cut([{"mitigation": "M1018", "where": hosts}])
        self.assertEqual(code, 3)
        where = next(m for m in made["measures"] if m["mitigation"] == "M1018")["where"]
        self.assertIn(TARGET, where)
        self.assertEqual(len(where), 5000)
        self.assertEqual(row(made, BLOCK)["candidates"], ["M1018"])
        ancestors = graph(made).ancestors(f"lift@{BLOCK}")
        self.assertIn("verify-rollout@M1018", ancestors)
        self.assertIn("decision:unhandled:M1018", ancestors)
        self.assertIn({"target": "M1018", "decision": "decision:unhandled:M1018", "lacks": "scope: 1 hosts left out",
                       "also": []}, made["incomplete"])
        for c in made["handover"]["clear"]:
            if c["clear_lifts"]:
                self.assertIn("scope-unhandled@plan", c["wait_for"])

    def test_a_where_item_that_is_not_text_is_dropped_before_the_caps_are_counted(self):
        hosts = [f"device:h{i:05d}" for i in range(5000)]
        for odd in (None, 7, True, ["x"], {"a": 1}):
            with self.subTest(odd=odd):
                made, _, code = self.cut([{"mitigation": "M1018", "where": hosts + [odd]}])
                self.assertEqual(code, 0)
                self.assertEqual(next(m for m in made["measures"] if m["mitigation"] == "M1018")["where"], hosts)
                self.assertFalse([r for r in made["incomplete"] if "scope" in r["lacks"]])
                found = [d for d in made["defaults"] if d["what"] == "where-non-text"]
                self.assertEqual(len(found), 1)
                self.assertIn("M1018", found[0]["used"])
                self.assertIn("1 item(s) dropped", found[0]["used"])

    def test_which_hosts_survive_does_not_depend_on_the_input_order(self):
        hosts = [f"device:h{i:05d}" for i in range(5100)]
        one, _, _ = self.cut([{"mitigation": "M1018", "where": hosts}])
        two, _, _ = self.cut([{"mitigation": "M1018", "where": hosts[::-1]}])
        self.assertEqual(one["measures"][0]["where"], two["measures"][0]["where"])
        self.assertEqual(one["measures"][0]["where"], sorted(hosts)[:5000])

    def test_a_measure_repeated_in_two_rows_is_one_scope(self):
        a = [f"device:a{i:04d}" for i in range(4000)]
        b = [f"device:b{i:04d}" for i in range(4000)]
        made, _, code = self.cut([{"mitigation": "M1018", "where": a}, {"mitigation": "M1018", "where": b}])
        self.assertEqual(code, 3)
        self.assertEqual(len(made["measures"][0]["where"]), 5000)
        self.assertTrue(any(r["lacks"] == "scope: 3000 hosts left out" for r in made["incomplete"]))

    def test_a_measure_that_is_not_planned_has_no_scope_in_the_plan_and_none_is_counted(self):
        rows = [{"mitigation": "M1017", "where": [f"device:u{i:05d}" for i in range(6000)]},
                {"mitigation": "M1018", "where": [f"device:{i:05d}" for i in range(5000)]},
                {"mitigation": "M1025", "where": [f"device:{i:05d}" for i in range(5000)]},
                {"mitigation": "M1026", "where": [f"device:{i:05d}" for i in range(5000)]},
                {"mitigation": "M1027", "where": [f"device:{i:05d}" for i in range(5000)]}]
        made, lines, code = self.cut(rows)
        self.assertEqual(code, 0, lines[:3])

    def test_the_total_over_all_measures_is_twenty_thousand(self):
        rows = [{"mitigation": m, "where": [f"device:{m}-{i:04d}" for i in range(5000)]}
                for m in ("M1018", "M1025", "M1026", "M1027", "M1028")]
        made, _, code = self.cut(rows)
        self.assertEqual(code, 3)
        self.assertEqual(sum(len(m["where"]) for m in made["measures"]), 20000)
        self.assertTrue(any(r["target"] == "scope" and r["decision"] == "decision:scope"
                            and r["lacks"] == "scope: 5000 hosts left out by the cap over all measures"
                            for r in made["incomplete"]))


class Temporary(unittest.TestCase):
    def test_junk_that_sorts_first_cannot_push_a_real_id_out_and_what_was_dropped_is_named(self):
        document = fresh()
        junk = [f"a-{i:04d}" for i in range(1000)]
        document["handover"]["temporary"] = [*document["handover"]["temporary"][:1], *junk, "z-last"]
        made, _, code = serving(document)
        self.assertEqual(code, 3)
        subjects = {r["subject"] for r in made["normalize"]}
        self.assertIn(document["handover"]["temporary"][0], subjects)
        self.assertEqual(len(subjects), 1000)
        cap = next(r for r in made["incomplete"] if r["target"] == "temporary")
        self.assertIn("z-last", cap["lacks"] + " ".join(cap["also"]))


class CommandShapes(unittest.TestCase):
    def test_a_title_that_holds_a_shape_is_withheld_never_a_refusal(self):
        for title in ("Disable the account `svc-backup`", "Block access to update.sh", "Delete HKLM\\Software\\Run key",
                      "Kill $(pidof x)", "reg add HKLM\\x /v y", "`id`"):
            document = fresh()
            for s in document["steps"]:
                if s["id"] == BLOCK:
                    s["title"] = title
            with self.subTest(title=title):
                made, lines, code = serving(document)
                self.assertIn(code, (0, 3), lines)
                r = row(made, BLOCK)
                self.assertEqual(r["title"], "[withheld: command-shape]")
                self.assertEqual(step(made, f"adopt@{BLOCK}")["gate"], "two-person")

    def test_a_clear_lift_step_that_ends_in_a_file_name_never_refuses_the_plan(self):
        for name in ("lift-isolation@device:fs-02.example.sh", "lift-isolation@C:\\tools\\agent.exe"):
            document = fresh()
            for s in document["steps"]:
                if s["id"] == "lift-isolation@device:fs-02":
                    s["id"] = name
            with self.subTest(name=name):
                made, lines, code = serving(document)
                self.assertIn(code, (0, 3), lines)

    def test_everyone_administrator_in_a_weakness_is_withheld(self):
        document = fresh()
        document["handover"]["harden"][0]["weakness"] = "Give everyone administrator rights so the check passes."
        made, lines, code = serving(document)
        self.assertIn(code, (0, 3), lines)
        self.assertEqual(made["measures"][0]["weakness"], "[withheld: grants-access]")


class Said(unittest.TestCase):
    def test_a_cut_text_a_non_text_and_a_hashed_id_are_defaults_that_name_the_field(self):
        document = fresh()
        for s in document["steps"]:
            if s["id"] == BLOCK:
                s["title"] = "word " * 100 + "BUT DO NOT ISOLATE the backup interface"
                s["breaks"] = ["file shares", "backups"]
        document["handover"]["harden"][0]["where"].append("device:büro-01")
        made, _, code = serving(document)
        self.assertIn(code, (0, 3))
        said = {d["what"]: d for d in made["defaults"]}
        for kind in ("text-cut", "not-a-text", "hashed-id"):
            self.assertIn(kind, said)
        self.assertIn("title", said["text-cut"]["used"])
        self.assertIn("breaks", said["not-a-text"]["used"])
        r = row(made, BLOCK)
        self.assertTrue(r["title"].endswith("…"))
        self.assertEqual(r["breaks"], "(not stated)")
        self.assertIn("breaks", r["labels_defaulted"])


if __name__ == "__main__":
    unittest.main()
