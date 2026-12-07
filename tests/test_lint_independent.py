"""The linter is written apart: it imports only four modules and nothing of the package, and its words match the data."""
import ast
import re
import tomllib
import unittest
from pathlib import Path

from attackharden import lint

PACKAGE = Path(__file__).resolve().parent.parent / "attackharden"
SOURCE = PACKAGE / "lint.py"
DATA = PACKAGE / "data"
BANNED = {"eval", "exec", "getattr", "__import__"}


def _toml(path):
    with open(path, "rb") as handle:
        return tomllib.load(handle)


class Independence(unittest.TestCase):
    def setUp(self):
        self.tree = ast.parse(SOURCE.read_text(encoding="utf-8"))

    def test_imports_only_four_modules(self):
        found = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                found |= {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                found.add(("." * node.level) + (node.module or ""))
        self.assertEqual(found, {"hashlib", "json", "re", "unicodedata"})

    def test_no_dynamic_code(self):
        names = {n.id for n in ast.walk(self.tree) if isinstance(n, ast.Name)}
        names |= {n.attr for n in ast.walk(self.tree) if isinstance(n, ast.Attribute)}
        self.assertEqual(names & BANNED, set())
        strings = {n.value for n in ast.walk(self.tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        self.assertEqual(strings & BANNED, set())


NOT_YET_IN_DATA = ("verify-adopt",)
DESIGN = Path(__file__).resolve().parent.parent / "docs" / "design.md"


def _design_block(name, kind="lint-list"):
    """The lines of the fenced block that follows the marker `<!-- lint-list: name -->` in the design."""
    lines = DESIGN.read_text(encoding="utf-8").splitlines()
    start = lines.index("<!-- %s: %s -->" % (kind, name))
    assert lines[start + 1].startswith("```"), name
    found = []
    for line in lines[start + 2:]:
        if line.startswith("```"):
            return found
        found.append(line)
    raise AssertionError("block %s is not closed" % name)


class Words(unittest.TestCase):
    """Each word list written out in the linter equals the data file that states it."""

    def test_roles(self):
        self.assertEqual(set(lint.ROLES), set(_toml(DATA / "rules" / "roles.toml")["role"]))

    def test_severity(self):
        data = _toml(DATA / "rules" / "severity.toml")
        self.assertEqual(list(lint.SEVERITIES), data["words"])
        self.assertEqual(list(lint.RAISING), data["raises"])

    def test_danger_classes(self):
        data = _toml(DATA / "rules" / "danger.toml")
        # the command shapes may live in the data's own check rows; no class of the data may be unknown here
        self.assertLessEqual({p["class"] for p in data["pattern"]}, set(lint.DANGER_CLASSES))
        self.assertLessEqual(set(lint.REFUSED), set(lint.DANGER_CLASSES))

    def test_the_command_shapes_are_the_designs_list_exactly(self):
        self.assertEqual(list(lint.COMMAND_SHAPES), _design_block("command-shape"))

    def test_the_wording_of_giving_everyone_administrator_rights_is_the_designs_list_exactly(self):
        self.assertEqual(list(lint.GRANTS_EVERYONE), _design_block("grants-everyone"))

    def test_every_class_of_the_screen_is_the_designs_list_exactly(self):
        """H2: one list. The design states each class; the linter refuses only what its lists match."""
        for name in ("fetch-and-run", "obscured", "instruction", "weakens-defence", "grants-access", "wipe"):
            self.assertEqual(list(lint.SCREEN_LISTS[name]) if name != "grants-access" else list(lint.GRANTS_ACCESS),
                             _design_block(name), name)
        self.assertEqual(list(lint.SCREEN_LISTS["grants-access"]),
                         _design_block("grants-access") + _design_block("grants-everyone"))
        self.assertEqual(list(lint.SCREEN_LISTS["command-shape"]), _design_block("command-shape"))
        self.assertEqual(set(lint.SCREEN_LISTS), set(lint.DANGER_CLASSES))

    def test_the_two_sentences_of_the_hand_back_are_the_designs_exactly(self):
        self.assertEqual([lint.CLEAR_MUST], _design_block("clear-must", "lint-text"))
        self.assertEqual([lint.EXECUTOR_CARRIES], _design_block("executor-carries", "lint-text"))
        self.assertEqual(lint.WAIT_CAP, 20)
        self.assertEqual([lint.HOLD_SENTENCE], _design_block("hold-sentence", "lint-text"))

    def test_the_actions_of_the_rules_are_the_designs_exactly(self):
        self.assertEqual(list(lint.KNOWN_ACTIONS), _design_block("known-actions", "lint-words"))
        self.assertLessEqual(set(lint.PERIODS), set(lint.KNOWN_ACTIONS))

    def test_the_design_has_no_list_the_linter_lacks(self):
        text = DESIGN.read_text(encoding="utf-8")
        marks = set(re.findall(r"<!-- lint-list: ([a-z-]+) -->", text))
        self.assertEqual(marks, set(lint.SCREEN_LISTS) | {"grants-everyone"})

    def test_mitigation_classes(self):
        data = _toml(DATA / "rules" / "classes.toml")
        used = {c for row in data["mitigation"].values() for c in row["classes"]}
        self.assertLessEqual(used, set(lint.CLASSES))

    def test_actions_and_their_classes(self):
        found = {}
        for path in sorted((DATA / "actions").glob("*.toml")):
            row = _toml(path)
            found[path.stem] = (row["kind"], tuple(row["classes"]))
            self.assertIn(row["phase"], lint.PHASES, path.name)
            self.assertIn(row["effect"], lint.EFFECTS, path.name)
            self.assertIn(row["reversible"], lint.REVERSIBLE, path.name)
        # an action the linter knows and the data does not yet have is named here, until the planner's data holds it
        expected = dict(lint.ACTIONS)
        for name in NOT_YET_IN_DATA:
            if name not in found:
                expected.pop(name)
        self.assertEqual(found, expected)

    def test_the_actions_of_clears_that_lift(self):
        data = _toml(DATA / "rules" / "normalize.toml")
        if "clear_lift_actions" in data:
            self.assertEqual(set(lint.CLEAR_LIFT_ACTIONS), set(data["clear_lift_actions"]))

    def test_periods(self):
        data = _toml(DATA / "rules" / "normalize.toml")
        self.assertEqual(lint.PERIOD_DEFAULT, data["default_days"])
        self.assertEqual(lint.PERIODS, data["days"])

    def test_the_rest_is_the_designs(self):
        self.assertEqual(lint.GATES, ("none", "approve", "two-person"))
        self.assertEqual(lint.EFFECTS, ("read-only", "changes", "destructive"))
        self.assertEqual(lint.LOCKOUT, ("auth-path", "network-path"))


if __name__ == "__main__":
    unittest.main()
