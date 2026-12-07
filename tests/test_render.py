"""The Markdown of a plan: everything from another document is a code span; what a person is asked to pass is shown."""
import re
import unittest

from attackharden import render

from .planning import build, fresh, sealed

HTML = "<b>APPROVED</b> <img src=x onerror=alert(1)>"


def planned(edit=None, **kw):
    document = fresh()
    if edit:
        edit(document)
    return build(sealed(document), as_of="2026-03-10", **kw)


def temporary_step(document):
    return next(s for s in document["steps"] if s["id"] in document["handover"]["temporary"])


class Spans(unittest.TestCase):
    def test_a_title_with_mark_up_is_printed_inside_a_code_span_and_nowhere_else(self):
        found = planned(lambda d: temporary_step(d).update(title=HTML, breaks=HTML))
        shown = render.markdown(found)
        self.assertIn(f"`{HTML}`", shown)
        without = re.sub(r"`[^`\n]*`", "", shown)
        self.assertNotIn("<b>", without)
        self.assertNotIn("onerror", without)

    def test_no_line_holds_a_tag_outside_a_code_span(self):
        found = planned(lambda d: d["handover"]["harden"][0].update(name=HTML, weakness=HTML))
        for line in render.markdown(found).splitlines():
            self.assertNotIn("<", re.sub(r"`[^`\n]*`", "", line), line)

    def test_every_step_and_its_title_of_the_json_are_in_the_markdown(self):
        found = planned()
        shown = render.markdown(found)
        for s in found["steps"]:
            self.assertIn(f"`{s['id']}` `{s['title']}`", shown)


class WhatAPersonPasses(unittest.TestCase):
    def test_a_changing_step_shows_what_it_does_breaks_rolls_back_and_how_it_is_verified(self):
        found = planned()
        shown = render.markdown(found)
        for s in found["steps"]:
            if s["action_effect"] == "read-only":
                continue
            for key in ("do", "breaks", "rollback"):
                self.assertIn(f"`{s[key]}`", shown, (s["id"], key))
            self.assertIn(f"`{s['verify']['text']}`", shown)

    def test_a_decision_shows_each_option_and_what_it_opens(self):
        found = planned()
        shown = render.markdown(found)
        for d in found["decisions"]:
            for o in d["options"]:
                self.assertIn(f"`{o['answer']}`: `{o['means']}`", shown)
                for opened in o["unblocks"]:
                    self.assertIn(opened, shown)

    def test_a_lift_by_the_response_with_no_step_named_says_so_and_a_hold_is_asked_for(self):
        found = planned()
        row = next(r for r in found["normalize"] if r["clear_lifts"] and r["candidates"])
        row["clear_lift"] = None
        shown = render.markdown(found)
        self.assertIn("the response plan names no lift step", shown)
        self.assertIn("ask the response plan to hold its lift until", shown)

    def test_a_row_that_nothing_lifts_does_not_say_the_response_lifts_it(self):
        found = planned()
        for r in found["normalize"]:
            if not r["clear_lifts"]:
                line = next(l for l in render.markdown(found).splitlines() if l.startswith(f"- `{r['subject']}`"))
                self.assertIn("nothing lifts it but this plan", line)
                self.assertNotIn("the response lifts it", line)
