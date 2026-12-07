"""The confirming gate, planner side: the hold sentence, the known actions, a damaged declaration, what a pack may add,
the caller's own plain plan, a step's status, and the way the private folder is opened."""
import copy
import json
import unittest

from attackharden import context, plan, rules, serve

from .planning import LIBRARY, RAW, RULES, SCREEN, fresh, sealed
from .support import REPO, tmp
from .test_context import GOOD, pack_in, read

SENTENCE = "The hold may last as long as the rollouts it waits for take."
AS_OF = "2026-03-10"


def serving(document=None, **kw):
    raw = RAW if document is None else json.dumps(document).encode()
    return serve.build(raw, LIBRARY, RULES, SCREEN, **{"as_of": AS_OF, "min_status": "drafted", "mitigations": (), **kw})


class HoldSentence(unittest.TestCase):
    def test_every_held_row_ends_its_question_with_the_exact_sentence(self):
        made = serving()[0]
        waits = {e["clear_step"]: e["wait_for"] for e in made["handover"]["clear"]}
        held = [r for r in made["normalize"] if waits[r["clear_step"]]]
        self.assertTrue(held)
        for r in held:
            question = next(d for d in made["decisions"] if d["id"] == r["decision"])["question"]
            with self.subTest(r["subject"]):
                self.assertTrue(question.endswith(SENTENCE), question)
        for r in made["normalize"]:
            if r not in held:
                self.assertNotIn(SENTENCE, next(d for d in made["decisions"] if d["id"] == r["decision"])["question"])

    def test_a_long_question_keeps_the_sentence_and_is_never_cut_in_a_name(self):
        for count in (3, 12, 26, 44, 200):
            names = [f"M{n:04d}-a-rather-long-measure-name" for n in range(count)]
            wait = [f"verify-rollout@{n}" for n in names][:20]
            text = plan.normalize_question(names, wait, True)
            with self.subTest(count):
                self.assertLessEqual(len(text), 600)
                self.assertTrue(text.endswith(SENTENCE), text)
                for word in text.replace(",", " ").split():
                    if "@" in word or word.startswith("M0"):
                        self.assertIn(word.rstrip(".").rstrip("…"), set(names) | set(wait) | {"…"}, word)
        long = plan.normalize_question([f"M{n:04d}" for n in range(200)], [f"verify-rollout@M{n:04d}" for n in range(20)], True)
        self.assertIn("…", long)
        self.assertIn("are done", long)

    def test_a_question_with_no_wait_has_no_sentence(self):
        self.assertNotIn(SENTENCE, plan.normalize_question(["M1018"], [], False))
        self.assertNotIn(SENTENCE, plan.normalize_question(["M1018"], [], True))


class KnownActions(unittest.TestCase):
    def test_the_rules_hold_clears_own_temporary_actions(self):
        self.assertEqual(sorted(RULES.known_actions),
                         ["block-endpoint", "disable-account", "isolate-host", "restrict-resource"])

    def test_an_action_word_the_rules_do_not_know_has_the_shortest_period(self):
        for word in ("odd", "weird-act", "ISOLATE-HOST", "isolate-host "):
            document = fresh()
            for s in document["steps"]:
                if s["id"] == "disable-account@user:m.ortiz":
                    s["action"] = word
            made = serving(sealed(document))[0]
            found = next(r for r in made["normalize"] if r["subject"] == "disable-account@user:m.ortiz")
            with self.subTest(word):
                self.assertEqual(found["due_in_days"], 7)
                self.assertIn("shortest", found["period_why"])
        made = serving()[0]
        self.assertEqual(next(r for r in made["normalize"] if r["subject"] == "disable-account@user:m.ortiz")["due_in_days"], 14)

    def test_the_list_is_a_list_of_action_words_in_the_rules_file(self):
        data = tmp() / "data"
        import shutil
        shutil.copytree(REPO / "attackharden" / "data", data)
        path = data / "rules" / "normalize.toml"
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace("known_actions = [", "known_actions = 5 #["), encoding="utf-8")
        with self.assertRaises(rules.Rejected):
            rules.load(data)


class Declaration(unittest.TestCase):
    def test_a_declaration_that_is_present_and_no_object_is_critical_an_absent_one_is_low(self):
        for value in (None, "HIGH", "", 5, ["HIGH"], True):
            document = fresh()
            document["declaration"] = value
            with self.subTest(value):
                self.assertEqual(serving(sealed(document))[0]["input"]["severity"], "CRITICAL")
        document = fresh()
        del document["declaration"]
        self.assertEqual(serving(sealed(document))[0]["input"]["severity"], "LOW")
        document["declaration"] = {}
        self.assertEqual(serving(sealed(document))[0]["input"]["severity"], "LOW")


STEP_TEXTS = ("subject", "action", "kind", "phase", "status", "title", "do", "breaks", "rollback", "verify", "approver")


class NoPack(unittest.TestCase):
    def test_a_plan_with_no_pack_has_no_how_window_or_holder(self):
        made = serving()[0]
        self.assertNotIn("context", made)
        for s in made["steps"]:
            self.assertIsNone(s.get("how"), s["id"])
            self.assertNotIn("window", s)
            self.assertNotIn("approver_holder", s)


class PackAddsItemsOnly(unittest.TestCase):
    def test_no_text_of_the_plain_plan_is_edited(self):
        plain = serving()[0]
        for root in (GOOD, pack_in('[[protected]]\ntarget = "device:ws-0142"\n[normalize]\ndays = 3\n'
                                   '[measure.M1032]\nhow = "Set it, then wipe the old policy."\nwindow = "now"\n')):
            laid = serving(context=read(root))[0]
            with self.subTest(root=str(root)[-12:]):
                by_id = {s["id"]: s for s in laid["steps"]}
                for s in plain["steps"]:
                    for key in STEP_TEXTS:
                        self.assertEqual(by_id[s["id"]][key], s[key], (s["id"], key))
                decisions = {d["id"]: d for d in laid["decisions"]}
                for d in plain["decisions"]:
                    self.assertEqual(decisions[d["id"]]["question"], d["question"])
                    self.assertEqual([(o["answer"], o["means"]) for o in decisions[d["id"]]["options"]],
                                     [(o["answer"], o["means"]) for o in d["options"]])
                for key in ("stop", "not_planned", "if_confirmed", "title", "min_status", "as_of"):
                    if key in plain:
                        self.assertEqual(laid[key], plain[key], key)
                rows = {r["subject"]: r for r in laid["normalize"]}
                for r in plain["normalize"]:
                    for key in ("title", "breaks", "rollback", "candidates", "clear_step", "clear_lift", "action", "target"):
                        self.assertEqual(rows[r["subject"]][key], r[key], key)
                measures = {m["mitigation"]: m for m in laid["measures"]}
                for m in plain["measures"]:
                    for key in ("name", "weakness", "status"):
                        if key in m:
                            self.assertEqual(measures[m["mitigation"]][key], m[key], key)


class StepStatus(unittest.TestCase):
    def test_a_step_never_claims_a_better_status_than_its_measure(self):
        made = serving()[0]
        order = ("skeleton", "drafted", "reviewed", "tested")
        statuses = {m["mitigation"]: m["status"] for m in made["measures"]}
        for s in made["steps"]:
            if s["subject"] in statuses:
                self.assertEqual(s["status"], statuses[s["subject"]], s["id"])
        self.assertTrue(any(v == "skeleton" for v in statuses.values()))
        self.assertTrue(all(s["status"] in order for s in made["steps"]))


class XForm(unittest.TestCase):
    def test_a_lift_id_outside_the_id_grammar_is_still_asked_to_be_held_under_its_x_form(self):
        # CLEAR's reader must normalise a lift ID the same way before it matches (noted for CLEAR): the planner writes
        # the x- form into clear_lift, and the row is held by a non-empty wait_for in the hand-over
        document = fresh()
        for s in document["steps"]:
            if s["id"] == "lift-isolation@device:fs-02":
                s["id"] = "lift-isolation@device:fs 02"
        made = serving(sealed(document))[0]
        found = next(r for r in made["normalize"] if r["subject"] == "isolate-host@device:fs-02")
        self.assertTrue(found["clear_lifts"])
        self.assertTrue(found["clear_lift"].startswith("x-"), found["clear_lift"])
        entry = next(e for e in made["handover"]["clear"] if e["clear_lift"] == found["clear_lift"])
        self.assertTrue(entry["wait_for"], entry)
        self.assertIn(found["clear_step"], made["handover"]["hardening_handback"]["rows"])
