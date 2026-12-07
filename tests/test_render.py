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


class TheRowAndTheSteps(unittest.TestCase):
    def test_every_step_shows_what_it_does_the_read_only_ones_too(self):
        found = planned()
        shown = render.markdown(found)
        lock = next(s for s in found["steps"] if s["action"] == "lockout-check")
        self.assertEqual(lock["action_effect"], "read-only")
        for s in found["steps"]:
            self.assertIn(f"  - do: `{s['do']}`", shown, s["id"])

    def test_a_decision_lists_what_comes_directly_after_and_not_what_it_holds(self):
        shown = render.markdown(planned())
        self.assertNotIn("Opens:", shown)
        self.assertIn("Directly after:", shown)

    def test_candidates_are_printed_only_where_replace_is_offered(self):
        found = planned()
        shown = render.markdown(found)
        for r in found["normalize"]:
            line = next(l for l in shown.splitlines() if l.startswith(f"- `{r['subject']}`"))
            offered = bool(r["candidates"]) and not r["clear_lifts"]
            self.assertEqual("Candidates to replace it:" in line, offered, r["subject"])
            self.assertEqual("Covering measures:" in line, not offered, r["subject"])

    def test_a_defaulted_label_and_a_withheld_text_are_shown_on_the_row(self):
        def edit(d):
            s = temporary_step(d)
            s.update(title="Block access to update.sh", breaks=["a", "b"])
            del s["approver"]
        found = planned(edit)
        shown = render.markdown(found)
        r = next(r for r in found["normalize"] if r["subject"] == temporary_step(fresh())["id"])
        line = next(l for l in shown.splitlines() if l.startswith(f"- `{r['subject']}`"))
        self.assertIn("labels not stated (defaulted): `approver`, `breaks`", line)
        self.assertIn("withheld: `title`", line)

    def test_what_the_reader_changed_is_said(self):
        found = planned(lambda d: temporary_step(d).update(title="word " * 100))
        shown = render.markdown(found)
        self.assertIn("## What the reader changed", shown)
        self.assertIn("text-cut", shown)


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
