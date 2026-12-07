"""Rules, actions and classes as data (design 3): what each file must say, and what a fault does."""
import re
import shutil
import tomllib
import unittest

from attackharden import checks, rules
from attackharden.library import DATA
from attackharden.model import CLASSES, LOCKOUT, Rejected

from .support import tmp

RULES = rules.load(DATA)


def copy_data():
    out = tmp() / "data"
    shutil.copytree(DATA, out)
    return out


def edited(name, old, new):
    out = copy_data()
    path = out / name
    text = path.read_text(encoding="utf-8")
    assert old in text, (name, old)
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    return out


class TheRules(unittest.TestCase):
    def test_twenty_two_rules_each_with_an_id_a_why_that_begins_with_it_and_a_risk(self):
        self.assertEqual([r["id"] for r in RULES.order], [f"H{i:02d}" for i in range(1, 23)])
        for row in RULES.order:
            with self.subTest(rule=row["id"]):
                self.assertTrue(row["why"].startswith(row["id"]))
                self.assertTrue(row["risk"].strip())
                self.assertIn(row["relate"], ("same", "covers", "overlap", "plan"))
                self.assertEqual(sorted(row), sorted(("id", "kind", "first", "then", "relate", "when", "why", "risk")))

    def test_every_class_a_rule_names_is_one_an_action_has(self):
        have = {c for a in RULES.actions.values() for c in a.classes} | set(RULES.actions) | {"any", "changing"}
        for row in RULES.order:
            for key in ("first", "then"):
                with self.subTest(rule=row["id"], key=key):
                    self.assertTrue(row[key] in have or row[key].startswith("decision:"), row[key])

    def test_a_duplicate_id_a_bad_relate_and_a_why_without_the_number_are_refused(self):
        for old, new in (('id = "H02"', 'id = "H01"'), ('relate = "covers"', 'relate = "near"'),
                         ('why = "H03: ', 'why = "H04: '), ('first = "inventory"', 'first = "nothing-has-this"'),
                         ('risk = "A held block nobody owns."', 'risk = ""'), ('when = ["lockout"]', 'when = ["vibes"]')):
            with self.subTest(change=new):
                with self.assertRaises(Rejected):
                    rules.load(edited("rules/order.toml", old, new))


class TheActions(unittest.TestCase):
    def test_the_seventeen_actions_ten_of_the_lifecycle_six_of_normalize_and_the_hand_over(self):
        self.assertEqual(len(RULES.actions), 17)
        kinds = [a.kind for a in RULES.actions.values()]
        self.assertEqual((kinds.count("halt"), kinds.count("normalize"), kinds.count("coordinate")), (10, 6, 1))
        self.assertIn("hand-over", RULES.actions)

    def test_every_text_is_one_line_with_no_command_shape_and_no_denied_term(self):
        denied = checks.load_denied(None)
        for name, action in RULES.actions.items():
            for key in ("title", "do", "verify", "rollback", "breaks"):
                text = getattr(action, key)
                with self.subTest(action=name, key=key):
                    self.assertEqual(text.splitlines(), [text])
                    self.assertEqual(checks.command_shape(text), "")
                    self.assertEqual(checks.denied_terms(text, denied), [])

    def test_the_effect_follows_the_class(self):
        for name, action in RULES.actions.items():
            with self.subTest(action=name):
                if set(action.classes) & {"look", "verify", "record", "inventory", "baseline", "notice", "lockout-check"}:
                    self.assertEqual(action.effect, "read-only")
                if "change" in action.classes:
                    self.assertEqual(action.effect, "changes")

    def test_an_action_that_looks_but_says_it_changes_is_refused(self):
        with self.assertRaises(Rejected):
            rules.load(edited("actions/inventory.toml", 'effect = "read-only"', 'effect = "changes"'))
        with self.assertRaises(Rejected):
            rules.load(edited("actions/apply-pilot.toml", 'effect = "changes"', 'effect = "read-only"'))

    def test_a_command_shape_and_a_denied_term_in_an_action_text_are_refused(self):
        for old, new in (("Record the present state", "Run the tool with --all and record the present state"),
                         ("Record the present state", "Ask splunk to record the present state")):
            with self.subTest(new=new):
                with self.assertRaises(Rejected):
                    rules.load(edited("actions/record-baseline.toml", old, new))

    def test_an_unknown_key_in_any_file_of_the_rules_folder_is_refused(self):
        for name, old in (("rules/normalize.toml", "default_days = 14"), ("rules/severity.toml", 'default = "LOW"'),
                          ("rules/roles.toml", 'title = "Legal"'), ("rules/order.toml", 'id = "H05"'),
                          ("actions/adopt.toml", 'phase = "normalize"')):
            with self.subTest(name=name):
                with self.assertRaises(Rejected):
                    rules.load(edited(name, old, old + "\nsurprise = 1"))
        with self.assertRaises(Rejected):
            rules.load(edited("rules/classes.toml", 'author = "model:assistant"', 'author = "model:assistant"\nowner = "x"'))


class TheClasses(unittest.TestCase):
    def test_a_row_each_of_the_44_and_a_known_one(self):
        table = tomllib.loads((DATA / "rules" / "classes.toml").read_text(encoding="utf-8"))["mitigation"]
        self.assertEqual(len(table), 44)
        for number, row in table.items():
            self.assertEqual(RULES.classes(number), (tuple(row["classes"]), row["approver"]))
            self.assertEqual(RULES.classes_status(number), "drafted")
        self.assertTrue(set(RULES.classes("M1032")[0]) <= set(CLASSES))

    def test_no_row_or_a_thing_that_is_no_id_is_the_lockout_pair(self):
        for mid in ("M0000", "", None, 7, ["M1032"], "m1032", "M1032 "):
            with self.subTest(mid=mid):
                self.assertEqual(RULES.classes(mid), (LOCKOUT, "system-owner"))

    def test_the_author_is_recorded_and_a_table_without_one_is_refused(self):
        self.assertTrue(RULES.classes_author)
        with self.assertRaises(Rejected):
            rules.load(edited("rules/classes.toml", 'author = "model:assistant"', ""))

    def test_a_row_that_is_not_sound_reads_as_the_lockout_pair(self):
        out = edited("rules/classes.toml", 'approver = "system-owner"', 'approver = "nobody"')
        first = rules.load(out)
        self.assertEqual(first.classes("M1013"), (LOCKOUT, "system-owner"))
        self.assertIsNone(first.classes_status("M1013"))


class ThePeriods(unittest.TestCase):
    def test_the_default_and_the_halves(self):
        self.assertEqual(RULES.default_days, 14)
        for action in ("lift-isolation", "unknown-action", None):
            self.assertEqual(RULES.days(action, "LOW"), 14)
        self.assertEqual(RULES.days("isolate-host", "LOW"), 7)
        self.assertEqual(RULES.days("isolate-host", "HIGH"), 3)
        for word in ("CRITICAL", "HIGH", "SEV-0", "", None, 5, ["HIGH"]):
            with self.subTest(word=word):
                self.assertEqual(RULES.days("x", word), 7)
        for word in ("LOW", "MODERATE"):
            self.assertEqual(RULES.days("x", word), 14)

    def test_never_under_one_never_more_than_the_default(self):
        out = edited("rules/normalize.toml", "default_days = 14", "default_days = 1")
        text = (out / "rules" / "normalize.toml").read_text(encoding="utf-8").replace("= 7", "= 1")
        (out / "rules" / "normalize.toml").write_text(text, encoding="utf-8")
        self.assertEqual(rules.load(out).days("x", "CRITICAL"), 1)
        for action in list(RULES._days) + ["x"]:
            for word in ("LOW", "MODERATE", "HIGH", "CRITICAL", "odd"):
                self.assertLessEqual(RULES.days(action, word), RULES.default_days)
                self.assertGreaterEqual(RULES.days(action, word), 1)
        with self.assertRaises(Rejected):
            rules.load(edited("rules/normalize.toml", "isolate-host = 7", "isolate-host = 30"))

    def test_the_three_lift_actions_of_the_response_plan(self):
        self.assertEqual(RULES.clear_lift_actions, {"lift-isolation", "enable-account", "lift-restriction"})

    def test_roles_and_severity_are_the_words_of_the_response_plan(self):
        from attackharden.model import ROLES, SEVERITIES
        self.assertEqual(sorted(RULES.roles), sorted(ROLES))
        out = edited("rules/severity.toml", '"HIGH", "CRITICAL"]\ndefault', '"HIGH", "SEVERE"]\ndefault')
        with self.assertRaises(Rejected):
            rules.load(out)
        self.assertEqual(SEVERITIES[-1], "CRITICAL")

    def test_the_hash_moves_with_a_file(self):
        out = edited("rules/normalize.toml", "default_days = 14", "default_days = 15")
        self.assertNotEqual(rules.load(out).sha256, RULES.sha256)
        self.assertTrue(re.fullmatch(r"[0-9a-f]{64}", RULES.sha256))


if __name__ == "__main__":
    unittest.main()


class TheDraftedCaution(unittest.TestCase):
    def test_a_drafted_row_that_stands_for_a_change_is_lockout_capable(self):
        self.assertEqual(RULES.classes("M1013")[0], ("maintenance",))
        self.assertTrue(RULES.lockout_capable("M1013"))
        for mid in ("M0000", "", None, 7):
            self.assertTrue(RULES.lockout_capable(mid))

    def test_a_row_that_makes_no_change_is_not(self):
        table = tomllib.loads((DATA / "rules" / "classes.toml").read_text(encoding="utf-8"))["mitigation"]
        for number, row in table.items():
            if set(row["classes"]) <= {"people", "no-measure"}:
                self.assertFalse(RULES.lockout_capable(number), number)
            else:
                self.assertTrue(RULES.lockout_capable(number), number)

    def test_the_header_says_so(self):
        text = (DATA / "rules" / "classes.toml").read_text(encoding="utf-8")
        self.assertIn("lockout_capable", text)


class TheRuleSplit(unittest.TestCase):
    def test_every_rule_from_h01_to_h24_is_applied_from_data_or_declared_engine_held(self):
        every = {f"H{i:02d}" for i in range(1, 25)}
        self.assertEqual(set(RULES.applied) | set(RULES.engine_held), every)
        self.assertFalse(set(RULES.applied) & set(RULES.engine_held))
        self.assertTrue({"H23", "H24"} <= set(RULES.engine_held))
        text = (DATA / "rules" / "order.toml").read_text(encoding="utf-8")
        for rid in RULES.engine_held:
            self.assertIn(rid, text)

    def test_the_rows_applied_as_data_make_no_cycle(self):
        actions = RULES.actions
        def nodes(name):
            if name == "any":
                return set(actions) | {"decision:x"}
            if name == "changing":
                return {a for a, v in actions.items() if v.effect != "read-only"}
            if name.startswith("decision:"):
                return {name}
            return {a for a, v in actions.items() if a == name or name in v.classes}
        edges = set()
        for row in RULES.order:
            if row["id"] in RULES.applied:
                edges |= {(a, b) for a in nodes(row["first"]) for b in nodes(row["then"]) if a != b}
        state = {}
        def visit(n):
            state[n] = 1
            for a, b in edges:
                if a == n:
                    self.assertNotEqual(state.get(b), 1, f"a cycle through {n} and {b}")
                    if b not in state:
                        visit(b)
            state[n] = 2
        for n in {a for a, _ in edges}:
            if n not in state:
                visit(n)

    def test_an_order_file_that_hides_a_rule_is_refused(self):
        with self.assertRaises(Rejected):
            rules.load(edited("rules/order.toml", '"H22", "H23"', '"H22", "H99", "H23"'))
        with self.assertRaises(Rejected):
            rules.load(edited("rules/order.toml", ', "H23", "H24"]', ']'))
