"""An incomplete plan is printed whole with the list of what is missing first, in the Markdown and in the JSON."""
import json
import unittest

from attackharden import render, serve

from .planning import LIBRARY, RULES, SCREEN, fresh, sealed
from .test_serve import serving


def plan_of(document):
    made, lines, code = serving(sealed(document))
    assert code == 3, (code, lines)
    return made


def unknown():
    document = fresh()
    document["handover"]["harden"].append({"mitigation": "M9999", "name": "x"})
    return document


def ghost():
    document = fresh()
    document["handover"]["temporary"].append("ghost@device:zz")
    return document


class List(unittest.TestCase):
    def test_the_markdown_begins_with_the_list(self):
        text = render.markdown(plan_of(unknown()))
        self.assertTrue(text.startswith("# INCOMPLETE PLAN"))
        self.assertLess(text.index("`M9999`"), text.index("# Hardening plan"))
        self.assertIn("decision:unhandled:M9999", text.split("# Hardening plan")[0])

    def test_the_json_begins_with_the_list(self):
        text = render.dumps(plan_of(unknown()))
        self.assertTrue(text.startswith('{\n "incomplete": ['), text[:40])
        self.assertEqual(json.loads(text)["incomplete"][0]["target"], "M9999")

    def test_the_printed_json_is_the_plan_whatever_its_order(self):
        made = plan_of(unknown())
        self.assertEqual(json.loads(render.dumps(made)), made)

    def test_a_whole_plan_has_no_list_and_says_what_it_rests_on_first(self):
        made, _, code = serving(fresh())
        self.assertEqual(code, 0)
        text = render.markdown(made)
        self.assertNotIn("INCOMPLETE", text)
        self.assertTrue(text.startswith("# Hardening plan\n\nRests on measure content at `skeleton`"))
        self.assertFalse(render.dumps(made).startswith('{\n "incomplete"'))


class Rows(unittest.TestCase):
    def test_a_temporary_measure_with_no_step_still_has_an_owner_and_a_decision_and_is_listed(self):
        made = plan_of(ghost())
        self.assertEqual([r["target"] for r in made["incomplete"]], ["ghost@device:zz"])
        row = next(r for r in made["normalize"] if r["subject"] == "ghost@device:zz")
        self.assertTrue(row["owner"] and row["decision"])
        self.assertTrue(render.markdown(made).startswith("# INCOMPLETE PLAN"))

    def test_nothing_is_taken_out_for_what_is_missing(self):
        whole, _, _ = serving(fresh())
        made = plan_of(unknown())
        self.assertEqual({s["id"] for s in made["steps"]}, {s["id"] for s in whole["steps"]})
        self.assertEqual([m["mitigation"] for m in made["measures"]], [m["mitigation"] for m in whole["measures"]])

    def test_the_unknown_id_is_never_replaced_by_the_nearest(self):
        made = plan_of(unknown())
        self.assertEqual(made["not_planned"][0]["mitigation"], "M9999")
        self.assertIsInstance(made["not_planned"][0]["nearest"], list)
        self.assertNotIn("M9999", [m["mitigation"] for m in made["measures"]])

    def test_every_exit_for_a_plan_with_a_list_is_three_and_never_zero(self):
        for document in (unknown(), ghost()):
            self.assertEqual(serving(sealed(document))[2], 3)
